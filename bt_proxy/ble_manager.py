"""BLE manager using bleak for scanning and GATT connections."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from typing import Any, AsyncIterator, Callable

from bleak import BleakClient, BleakScanner
from bleak.assigned_numbers import AdvertisementDataType
from bleak.exc import BleakError
from bleak.backends.bluezdbus.version import _get_bluetoothctl_version

try:  # bleak >= 2.0: typed "Bluetooth not available" exception + reason enum
    from bleak.exc import (
        BleakBluetoothNotAvailableError,
        BleakBluetoothNotAvailableReason,
    )
except ImportError:  # pragma: no cover - older bleak
    BleakBluetoothNotAvailableError = None  # type: ignore[assignment,misc]
    BleakBluetoothNotAvailableReason = None  # type: ignore[assignment,misc]
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

try:  # bleak >= 1.0 exposes these from bleak.args.bluez
    from bleak.args.bluez import BlueZScannerArgs, OrPattern
except ImportError:  # pragma: no cover - older bleak layout
    from bleak.backends.bluezdbus.scanner import BlueZScannerArgs  # type: ignore
    from bleak.backends.bluezdbus.advertisement_monitor import (  # type: ignore
        OrPattern,
    )

try:  # bleak's own dependency on Linux; absent elsewhere, and then we simply
    # cannot answer "is the adapter powered?" and never pretend to.
    from bleak.backends.bluezdbus.manager import get_global_bluez_manager
    from dbus_fast import BusType, Message, MessageType, Variant
    from dbus_fast.aio import MessageBus
except ImportError:  # pragma: no cover - non-BlueZ platforms
    MessageBus = None  # type: ignore[assignment,misc]

from . import proto

logger = logging.getLogger(__name__)

# Default MTU for BLE connections
DEFAULT_MTU = 23
MTU_ACQUIRE_TIMEOUT = 10.0

# Connection retry settings
CONNECT_TIMEOUT = 30.0
CONNECT_RETRY_DELAY = 2.0
CONNECT_MAX_RETRIES = 3

# How long pairing may take; the ESPHome client gives up after 30 s
PAIR_TIMEOUT = 25.0

# How long to wait on D-Bus when asking BlueZ whether the adapter is powered.
# Short: the answer is only used to refuse a false "running", and a wedged
# bluetoothd is exactly when this call hangs, so it must not delay the start.
ADAPTER_POWER_QUERY_TIMEOUT = 5.0

# Per-device connect-failure backoff. Home Assistant retries failed connections
# aggressively; without a brake we relay every retry straight to BlueZ and the
# controller, and that churn can tip a flaky single-radio adapter over the edge
# (it's what triggered a bluetoothd wedge in testing). Each consecutive failure
# pushes the next allowed attempt out (linear, capped); a success clears it.
CONNECT_FAIL_BACKOFF_STEP = 5.0
CONNECT_FAIL_BACKOFF_MAX = 60.0
# A connect that "succeeds" instantly but isn't really connected (a phantom
# connection — BlueZ returns success yet the link is dead, MTU acquire reports
# "Not connected"), or D-Bus calls returning NoReply, means bluetoothd itself
# is wedged. The proxy can't fix that (it's a host daemon), so we back off hard
# and log how to recover rather than flapping every reconnect.
DAEMON_WEDGE_BACKOFF = 120.0

# Scanner start can fail transiently — most commonly BlueZ "InProgress" when a
# previous discovery session hasn't been fully torn down yet. We make a few
# gentle attempts, releasing the stale session between them, rather than either
# crashing (a supervisor restart-loop hammers a flaky adapter) or retrying in a
# tight loop. A persistent failure usually means the controller is wedged at the
# HCI level (dmesg "hci0: Opcode 0x200c failed"), which only an adapter reset
# clears — so we stop and report FAILED instead of flooding it with more scan
# commands.
SCAN_START_MAX_RETRIES = 3
SCAN_START_RETRY_DELAY = 2.0
# While the scanner is down we re-arm it on a slow, single-attempt cadence so it
# self-heals from a transient failure (or a manual adapter reset) without
# hammering the controller.
SCAN_REARM_INTERVAL = 60.0

# A scanner that BlueZ ACCEPTED is not a scanner that is working. StartDiscovery can
# return success while the controller delivers nothing at all: a controller whose firmware
# handshake fails ("Reading QCA version information failed (-110)") still accepts the call,
# and so does one whose single discovery session another scanner stack has taken over.
# Setting `_scanning` from the start call alone therefore makes a dead radio
# indistinguishable from a quiet one — the proxy reports RUNNING, the re-arm loop exits
# satisfied, and nothing further is logged. So liveness is measured from advertisements
# arriving, not from the API call returning: if none arrive for this long while we believe
# we are scanning, tear the scanner down and re-arm it. Off (0) by default: silence only
# proves something where there is steady BLE traffic, and on a quiet site this would keep
# restarting a healthy scanner. Opt in with --advert-timeout.
ADVERT_SILENCE_TIMEOUT = 0.0
ADVERT_WATCHDOG_INTERVAL = 30.0

# How often to check whether bluetoothd was replaced, on top of being told by D-Bus
# (see _bluez_watch_loop).
BLUEZ_WATCH_INTERVAL = 60.0
# A restarted bluetoothd takes its bus name before it has registered and powered the
# adapter. Starting in that gap fails, and a passive start that fails there could get
# passive scanning written off for the whole process, so give the adapter this long.
ADAPTER_READY_TIMEOUT = 30.0

# Passive scanning via the BlueZ AdvertisementMonitor1 D-Bus interface needs
# BlueZ >= 5.56 (and the daemon started with --experimental). On older BlueZ
# we must not even attempt it. See:
# https://github.com/hbldh/bleak/commit/2d70d1c0727b1319d57effac36c70c1c891e51e9
PASSIVE_MIN_BLUEZ_VERSION = (5, 56)

# BlueZ passive scanning requires "or_patterns"; without them bleak raises.
# Matching the advertising FLAGS field (LE General / Limited Discoverable)
# captures effectively all connectable advertisements, mirroring what Home
# Assistant's own habluetooth passive scanner uses.
PASSIVE_SCAN_OR_PATTERNS = [
    OrPattern(0, AdvertisementDataType.FLAGS, b"\x06"),
    OrPattern(0, AdvertisementDataType.FLAGS, b"\x1a"),
]


def _is_link_dead_error(error: Exception) -> bool:
    """Whether an exception means the BLE link is actually dead.

    Distinguishes a real disconnect / wedged-daemon condition from a benign
    transient: "Not connected" and D-Bus "NoReply" mean the link is gone (or
    bluetoothd is wedged holding stale state), as opposed to e.g. a slow MTU
    negotiation that shouldn't fail an otherwise good connection.
    """
    err = str(error)
    return "Not connected" in err or "NoReply" in err


def _adapter_powered_off_error(error: Exception) -> bool:
    """Whether a scanner-start error means the adapter is powered off.

    Most likely case is that the adapter is rfkill-(soft)blocked, or just
    powered down.

    """
    return (
        BleakBluetoothNotAvailableError is not None
        and isinstance(error, BleakBluetoothNotAvailableError)
        and error.reason == BleakBluetoothNotAvailableReason.POWERED_OFF
    )


def _is_daemon_wedge_error(error: Exception | None) -> bool:
    """Whether a connect failure looks like a wedged bluetoothd daemon.

    The tells are a phantom connection (BlueZ claims success but the link is
    dead) or D-Bus calls timing out with NoReply — neither is fixable from the
    proxy, so we treat them specially (hard backoff + a recovery hint).
    """
    if error is None:
        return False
    err = str(error)
    return "phantom" in err or "NoReply" in err or "Not connected" in err


@contextlib.asynccontextmanager
async def _ready_to_pair(client: BleakClient) -> AsyncIterator[None]:
    """Set BlueZ up for pairing without a PIN while this lasts.

    BlueZ won't pair without an agent to approve it, and nothing provides one on a
    machine without a desktop. An agent registered on the D-Bus connection that asks
    for the pairing (bleak's) is used for that alone, and goes away with it. The
    adapter also has to be "pairable", or BlueZ doesn't keep the pairing.
    """
    backend = getattr(client, "_backend", client)
    client_bus = getattr(backend, "_bus", None)
    if MessageBus is None or client_bus is None:
        yield
        return

    async def call(
        bus: MessageBus, path: str, member: str, signature: str, *body: Any
    ) -> Message:
        interface, _, member = member.rpartition(".")
        return await bus.call(
            Message(
                destination="org.bluez",
                path=path,
                interface=interface,
                member=member,
                signature=signature,
                body=list(body),
            )
        )

    # Fails if an earlier attempt on this connection did it already, which is fine.
    await call(
        client_bus,
        "/org/bluez",
        "org.bluez.AgentManager1.RegisterAgent",
        "os",
        "/bt_proxy/agent",
        "NoInputNoOutput",
    )
    adapter = backend._device_path.rpartition("/")[0]
    pairable = ("org.bluez.Adapter1", "Pairable")
    properties = "org.freedesktop.DBus.Properties"
    # Not on bleak's connection, which it closes if the device drops out meanwhile.
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    try:
        reply = await call(bus, adapter, f"{properties}.Get", "ss", *pairable)
        turn_on = (
            reply.message_type is MessageType.METHOD_RETURN and not reply.body[0].value
        )
        if turn_on:
            value = Variant("b", True)
            await call(bus, adapter, f"{properties}.Set", "ssv", *pairable, value)
        try:
            yield
        finally:
            if turn_on:
                value = Variant("b", False)
                await call(bus, adapter, f"{properties}.Set", "ssv", *pairable, value)
    finally:
        bus.disconnect()


def _mtu_from_bluez(client: BleakClient) -> int | None:
    """The MTU, for devices where bleak shouldn't ask. None where it may.

    Without a write-without-response characteristic, bleak turns on notifications
    just to learn the MTU. A device that wants to be paired first may hang up on that:
    then it could never be paired, and BlueZ can be left thinking notifications are
    still in use. BlueZ 5.62 and later reports the MTU anyway; before that, settle for
    the default.
    """
    services = getattr(client, "services", None)
    chars = list(services.characteristics.values()) if services else []
    if not chars or any("write-without-response" in c.properties for c in chars):
        return None
    # Older versions of bleak keep just the properties here, newer ones (path, properties)
    props = [c.obj[1] if isinstance(c.obj, tuple) else c.obj for c in chars]
    return max((p["MTU"] for p in props if "MTU" in p), default=DEFAULT_MTU)


class BLEConnection:
    """Manages a single active BLE GATT connection."""

    def __init__(
        self,
        address: int,
        on_disconnect: Callable[[int], None],
        on_notify: Callable[[int, int, bytes], None],
    ):
        self.address = address
        self.mac = proto.int_to_mac(address)
        self.client: BleakClient | None = None
        self._mtu_size = DEFAULT_MTU
        self._on_disconnect = on_disconnect
        self._on_notify = on_notify
        self._notify_handles: set[int] = set()
        self._cleanup_task: asyncio.Task[None] | None = None
        self._connecting_client: BleakClient | None = None

    @property
    def connected(self) -> bool:
        return self.client is not None and self.client.is_connected

    @property
    def mtu_size(self) -> int:
        return self._mtu_size

    def _disconnected_callback(self, client: BleakClient) -> None:
        if client is not self.client:
            # A late callback from an earlier connect attempt's client must not
            # tear down the live one.
            logger.info("Ignoring stale disconnect callback for %s", self.mac)
            return
        if self._cleanup_task is not None:
            return
        logger.info("Device %s disconnected", self.mac)
        self._notify_handles.clear()
        # Bleak 3 keeps its D-Bus socket after a peripheral disconnect until
        # disconnect() is explicitly awaited, even when is_connected is false.
        # Not while connect() is still running for this client: bleak retries a
        # mid-connect drop itself, and closing the bus under it breaks that.
        # connect() cleans up if the attempt fails.
        if client is not self._connecting_client:
            self._cleanup_task = asyncio.create_task(
                self._disconnect_client(client)
            )
        self._on_disconnect(self.address)

    async def connect(self, ble_device: BLEDevice | None = None) -> None:
        """Connect to the BLE device.

        If ble_device is provided (from scanner cache), use it directly.
        Otherwise fall back to MAC string.
        """
        # Finish the previous attempt's bus cleanup before replacing its client.
        await self.disconnect()
        logger.info("Connecting to %s", self.mac)
        target: BLEDevice | str = ble_device if ble_device else self.mac
        self.client = BleakClient(
            target,
            disconnected_callback=self._disconnected_callback,
            timeout=CONNECT_TIMEOUT,
        )
        self._connecting_client = self.client
        try:
            await self.client.connect()
            await self._wait_for_services()
            await self._acquire_mtu()
            # A genuine connection is actually connected once connect() returns.
            # If BlueZ reports success but the link isn't really up (a phantom
            # connection — typically when bluetoothd is wedged and holding stale
            # state), treat it as a failure so the caller backs off instead of
            # "succeeding" with a dead handle that fails every subsequent GATT op.
            if not self.client.is_connected:
                raise BleakError(
                    f"phantom connection to {self.mac}: BlueZ reported success "
                    f"but the device is not connected"
                )
        except BaseException:
            # Failed or cancelled attempts can also own a D-Bus connection.
            await self.disconnect()
            raise
        finally:
            self._connecting_client = None
        logger.info("Connected to %s (MTU=%d)", self.mac, self.mtu_size)

    async def _wait_for_services(self) -> None:
        """Look again if a device seems to have no services.

        BlueZ can announce that it has resolved the services just before it adds them,
        and bleak, which looks only once, then finds none.
        """
        backend = getattr(self.client, "_backend", self.client)
        # Its name depends on the version of bleak
        fetch = getattr(backend, "_get_services", None) or getattr(
            backend, "get_services", None
        )
        if fetch is None or backend.services.characteristics:
            return
        seen = 0
        for _ in range(10):
            await asyncio.sleep(0.1)
            backend.services = None  # or bleak returns the same empty list
            found = len((await fetch()).characteristics)
            if found and found == seen:  # nothing more has arrived
                logger.debug(f"Services of {self.mac} arrived late")
                return
            seen = found

    async def _acquire_mtu(self) -> None:
        """Ask Bleak/BlueZ to negotiate and cache the ATT MTU."""
        if not self.client:
            return

        mtu = _mtu_from_bluez(self.client)
        if mtu is not None:
            self._mtu_size = mtu
            return

        backend = getattr(self.client, "_backend", self.client)
        acquire_mtu = getattr(backend, "_acquire_mtu", None)
        if acquire_mtu is not None:
            try:
                await asyncio.wait_for(acquire_mtu(), timeout=MTU_ACQUIRE_TIMEOUT)
            except Exception as e:
                # MTU acquire is best-effort and a hiccup shouldn't fail a good
                # connection — but "Not connected"/"NoReply" here means the link
                # is actually dead (phantom connection / wedged daemon), so let
                # it propagate to fail the connect rather than report MTU=23.
                if _is_link_dead_error(e):
                    raise
                logger.warning("Failed to acquire MTU for %s: %s", self.mac, e)

        mtu_size = getattr(backend, "_mtu_size", None)
        if isinstance(mtu_size, int) and mtu_size >= DEFAULT_MTU:
            self._mtu_size = mtu_size

    async def disconnect(self) -> None:
        """Release the client and its D-Bus socket, including after link loss."""
        self._notify_handles.clear()
        client, self.client = self.client, None
        task, self._cleanup_task = self._cleanup_task, None
        if task is not None:
            # The remote-disconnect callback already started this cleanup.
            await asyncio.shield(task)
        elif client is not None:
            await self._disconnect_client(client)

    async def _disconnect_client(self, client: BleakClient) -> None:
        """Best-effort cleanup; report failures without masking a connect error."""
        try:
            await client.disconnect()
        except Exception:
            logger.warning("Client cleanup failed for %s", self.mac, exc_info=True)

    async def pair(self) -> None:
        """Pair with the device, unless it already is.

        Nobody is here to enter a PIN, so this only works for devices that don't need
        one. BlueZ remembers the pairing itself, also across restarts.
        """
        client = self.client
        if not client:
            raise RuntimeError("Not connected")
        async with _ready_to_pair(client):
            paired = await asyncio.wait_for(client.pair(), timeout=PAIR_TIMEOUT)
        if paired is False:  # how older versions of bleak report a failure
            raise BleakError("pairing failed")

    async def unpair(self) -> None:
        """Forget the pairing, which also ends the connection."""
        # Taking the client first keeps its disconnect callback quiet: the caller
        # reports the disconnect once the client has its answer.
        client, self.client = self.client, None
        if not client:
            raise RuntimeError("Not connected")
        self._notify_handles.clear()
        try:
            await client.unpair()
        finally:
            await self._disconnect_client(client)

    async def get_services(self) -> list[bytes]:
        """Discover GATT services and return encoded service messages."""
        if not self.client or not self.client.is_connected:
            return []

        services = self.client.services
        encoded_services: list[bytes] = []

        for service in services:
            uuid_ints = proto.uuid_to_128bit_ints(str(service.uuid))
            encoded_chars: list[bytes] = []

            for char in service.characteristics:
                char_uuid_ints = proto.uuid_to_128bit_ints(str(char.uuid))
                encoded_descs: list[bytes] = []

                for desc in char.descriptors:
                    desc_uuid_ints = proto.uuid_to_128bit_ints(str(desc.uuid))
                    encoded_descs.append(
                        proto.encode_ble_gatt_descriptor(
                            desc_uuid_ints, desc.handle
                        )
                    )

                encoded_chars.append(
                    proto.encode_ble_gatt_characteristic(
                        char_uuid_ints,
                        char.handle,
                        _bleak_props_to_int(char.properties),
                        encoded_descs,
                    )
                )

            encoded_services.append(
                proto.encode_ble_gatt_service(
                    uuid_ints, service.handle, encoded_chars
                )
            )

        return encoded_services

    async def read_characteristic(self, handle: int) -> bytes:
        """Read a GATT characteristic by handle."""
        if not self.client:
            raise RuntimeError("Not connected")
        char = _find_char_by_handle(self.client, handle)
        return bytes(await self.client.read_gatt_char(char))

    async def write_characteristic(
        self, handle: int, data: bytes, response: bool
    ) -> None:
        """Write to a GATT characteristic by handle."""
        if not self.client:
            raise RuntimeError("Not connected")
        char = _find_char_by_handle(self.client, handle)
        await self.client.write_gatt_char(char, data, response=response)

    async def read_descriptor(self, handle: int) -> bytes:
        """Read a GATT descriptor by handle."""
        if not self.client:
            raise RuntimeError("Not connected")
        return bytes(await self.client.read_gatt_descriptor(handle))

    async def write_descriptor(self, handle: int, data: bytes) -> None:
        """Write to a GATT descriptor by handle.

        On BlueZ, CCCD (0x2902) descriptor writes must be converted to
        start_notify/stop_notify calls since BlueZ manages the CCCD
        internally and rejects direct writes.
        """
        if not self.client:
            raise RuntimeError("Not connected")

        # Check if this is a CCCD descriptor write
        cccd_char = self._find_cccd_parent(handle)
        if cccd_char is not None:
            if data in (b"\x01\x00", b"\x02\x00"):
                # Enable notifications/indications
                logger.debug(
                    "Converting CCCD write on handle %d to start_notify "
                    "on char handle %d",
                    handle,
                    cccd_char.handle,
                )
                await self.start_notify(cccd_char.handle)
                return
            elif data == b"\x00\x00":
                # Disable notifications
                logger.debug(
                    "Converting CCCD write on handle %d to stop_notify "
                    "on char handle %d",
                    handle,
                    cccd_char.handle,
                )
                await self.stop_notify(cccd_char.handle)
                return

        await self.client.write_gatt_descriptor(handle, data)

    def _find_cccd_parent(self, desc_handle: int) -> BleakGATTCharacteristic | None:
        """If desc_handle points to a CCCD (UUID 2902), return the parent char."""
        if not self.client or not self.client.services:
            return None
        for service in self.client.services:
            for char in service.characteristics:
                for desc in char.descriptors:
                    if desc.handle == desc_handle and "2902" in str(desc.uuid):
                        return char
        return None

    async def start_notify(self, handle: int) -> None:
        """Enable notifications for a characteristic."""
        if handle in self._notify_handles:
            logger.debug("Notifications already active for handle %d", handle)
            return
        if not self.client:
            raise RuntimeError("Not connected")
        char = _find_char_by_handle(self.client, handle)

        def callback(sender: BleakGATTCharacteristic, data: bytearray) -> None:
            self._on_notify(self.address, handle, bytes(data))

        await self.client.start_notify(char, callback)
        self._notify_handles.add(handle)

    async def stop_notify(self, handle: int) -> None:
        """Disable notifications for a characteristic."""
        if not self.client:
            raise RuntimeError("Not connected")
        char = _find_char_by_handle(self.client, handle)
        await self.client.stop_notify(char)
        self._notify_handles.discard(handle)


def _find_char_by_handle(
    client: BleakClient, handle: int
) -> BleakGATTCharacteristic | int:
    """Find a characteristic by its handle. Falls back to handle int."""
    if client.services:
        for service in client.services:
            for char in service.characteristics:
                if char.handle == handle:
                    return char
    return handle


def _bleak_props_to_int(properties: list[str]) -> int:
    """Convert bleak property strings to the ESPHome property bitmask."""
    prop_map = {
        "broadcast": 0x01,
        "read": 0x02,
        "write-without-response": 0x04,
        "write": 0x08,
        "notify": 0x10,
        "indicate": 0x20,
        "authenticated-signed-writes": 0x40,
        "extended-properties": 0x80,
    }
    result = 0
    for prop in properties:
        result |= prop_map.get(prop.lower(), 0)
    return result


class BLEManager:
    """Manages BLE scanning and active connections."""

    def __init__(
        self,
        max_connections: int = 3,
        adapter: str | None = None,
        advert_timeout: float = ADVERT_SILENCE_TIMEOUT,
    ):
        self.max_connections = max_connections
        self._adapter = adapter
        self._connections: dict[int, BLEConnection] = {}
        self._connecting: set[int] = set()
        # Per-device connect-failure backoff: address -> (fail_count, next_ts).
        # Throttles reconnect storms so we don't hammer a flaky controller.
        self._connect_backoff: dict[int, tuple[int, float]] = {}
        # Latch so the "bluetoothd is wedged" recovery hint is logged once per
        # episode, not on every flapping reconnect.
        self._daemon_wedge_logged = False
        self._scanner: BleakScanner | None = None
        # Mode requested by the client (Home Assistant).
        self._scan_active = True
        # Mode actually in use; falls back to active when passive scanning
        # is requested but unavailable on this BlueZ stack.
        self._effective_scan_active = True
        # Passive-scan capability is probed once and cached for the process
        # lifetime: once ruled out (old BlueZ, or a runtime failure such as
        # the daemon not running with --experimental) we stop attempting it.
        self._passive_checked = False
        self._passive_unavailable = False
        self._scanning = False
        # Background task that slowly re-arms the scanner after a failed start.
        self._scan_rearm_task: asyncio.Task | None = None
        # Advertisement watchdog: proves the scanner is actually receiving, not just
        # that BlueZ accepted the start call. See ADVERT_SILENCE_TIMEOUT.
        self._advert_timeout = advert_timeout
        self._last_advert = 0.0
        self._advert_watchdog_task: asyncio.Task | None = None
        # bluetoothd restart detection: the bus name that owned org.bluez when we last
        # looked ("" = not running, None = never looked). See _bluez_watch_loop.
        self._bluez_watch_task: asyncio.Task | None = None
        self._bluez_owner: str | None = None
        self._bluez_recovered_at = float("-inf")
        # Serialises scanner starts and teardowns: set_scan_mode, the re-arm loop and a
        # bluetoothd restart can overlap, and must not each start a scanner.
        self._scan_lock = asyncio.Lock()
        self._adv_callback: Callable[
            [int, int, int, bytes], None
        ] | None = None
        self._disconnect_callback: Callable[[int], None] | None = None
        self._notify_callback: Callable[[int, int, bytes], None] | None = None
        self._scanner_state_callback: Callable[[int], None] | None = None
        # Cache BLEDevice objects from scanner for use in connections
        self._device_cache: dict[str, BLEDevice] = {}

    def set_callbacks(
        self,
        on_advertisement: Callable[[int, int, int, bytes], None],
        on_disconnect: Callable[[int], None],
        on_notify: Callable[[int, int, bytes], None],
        on_scanner_state: Callable[[int], None] | None = None,
    ) -> None:
        self._adv_callback = on_advertisement
        self._disconnect_callback = on_disconnect
        self._notify_callback = on_notify
        self._scanner_state_callback = on_scanner_state

    @property
    def free_connections(self) -> int:
        return self.max_connections - len(self._connections)

    @property
    def allocated_addresses(self) -> list[int]:
        return list(self._connections.keys())

    def _detection_callback(
        self, device: BLEDevice, advertisement_data: AdvertisementData
    ) -> None:
        """Called by BleakScanner for each advertisement."""
        # The watchdog's only evidence that the radio is alive. Stamped before the
        # early return below, so a proxy with no client attached still counts as
        # receiving rather than looking silent.
        self._last_advert = time.monotonic()

        # Cache the BLEDevice object for use in connections
        self._device_cache[device.address.upper()] = device

        if self._adv_callback is None:
            return

        address_int = proto.mac_to_int(device.address)

        # Build raw advertisement data from the advertisement_data
        raw_data = _build_raw_adv_data(advertisement_data)

        # Determine address type (public=0, random=1)
        details = getattr(device, "details", None)
        address_type = 0
        if details:
            if isinstance(details, dict):
                address_type = details.get("address_type", 0)
            elif hasattr(details, "address_type"):
                address_type = getattr(details, "address_type", 0)

        rssi = advertisement_data.rssi if advertisement_data.rssi else -127

        self._adv_callback(address_int, rssi, address_type, raw_data)

    async def start_scanning(self) -> None:
        """Start BLE scanning, unless it is already running."""
        async with self._scan_lock:
            await self._start_scanning()

    async def _start_scanning(self) -> None:
        """Start BLE scanning (call with _scan_lock held).

        Honours the client-requested mode, but only runs passive scanning if
        BlueZ supports it. If a requested passive scan can't be started it
        falls back to active scanning for the rest of the process.

        The scanner is long-lived: it keeps running across GATT connections
        (BlueZ time-slices discovery and connections on a single radio just
        fine — that's the normal proxy behaviour). Start is retried a few times
        for transient BlueZ errors but never hammered — see the constants.
        """
        if self._scanning:
            return

        use_passive = (
            not self._scan_active and await self._passive_scan_available()
        )
        self._effective_scan_active = not use_passive

        configured = "active" if self._scan_active else "passive"
        effective = "active" if self._effective_scan_active else "passive"
        logger.info(
            f"Starting BLE scanner (configured={configured}, mode={effective})"
        )
        if self._scanner_state_callback:
            self._scanner_state_callback(proto.SCANNER_STATE_STARTING)

        # Ask before starting, not after: see _adapter_powered.
        if await self._adapter_powered() is False:
            logger.error(
                f"Not starting the BLE scanner: {self._adapter} is powered off. "
                f"On the host check 'rfkill list' and power it on ('bluetoothctl "
                f"power on' or 'sudo hciconfig {self._adapter} up'). Will re-try "
                f"every {int(SCAN_REARM_INTERVAL)}s."
            )
            await self._fail_scanner_start()
            return

        try:
            if use_passive:
                try:
                    await self._start_scanner_with_retry(passive=True)
                except Exception as e:
                    # Passive failed at runtime (e.g. BlueZ not started with
                    # --experimental). Fall back to active scanning. If active
                    # also fails the problem isn't passive-specific (e.g. the
                    # adapter is powered off), so leave passive enabled for a
                    # later retry rather than permanently disabling it.
                    logger.warning(
                        f"Passive scanning failed to start ({e}); "
                        f"falling back to active scanning"
                    )
                    await self._start_scanner_with_retry(passive=False)
                    # Active works but passive doesn't: don't attempt passive
                    # again for the rest of the process.
                    self._passive_unavailable = True
                    self._effective_scan_active = True
            else:
                await self._start_scanner_with_retry(passive=False)
        except Exception as e:
            # Couldn't start even after a few gentle retries. Don't crash (a
            # supervisor restart-loop just hammers the adapter) and don't retry
            # in a tight loop. Report FAILED and re-arm slowly in the background
            # so we self-heal from a transient fault (or a manual reset).
            adapter = self._adapter or "hci0"
            if _adapter_powered_off_error(e):
                # The adapter isn't powered — most often soft-blocked by rfkill
                # on a fresh install, not a controller wedge. Point at the real
                # fix (a host action; even a privileged container can't power on
                # an rfkill-blocked host adapter).
                logger.error(
                    f"Could not start BLE scanner: the Bluetooth adapter is "
                    f"powered off or blocked ({e}). On a fresh install it's "
                    f"usually soft-blocked by rfkill — on the host run "
                    f"'sudo rfkill unblock bluetooth', then 'sudo hciconfig "
                    f"{adapter} up' (or 'bluetoothctl power on') if it's still "
                    f"down. Will re-try every {int(SCAN_REARM_INTERVAL)}s."
                )
            else:
                logger.error(
                    f"Could not start BLE scanner after {SCAN_START_MAX_RETRIES} "
                    f"attempts: {e}. The Bluetooth controller may be wedged at "
                    f"the HCI level (look for 'hci0: Opcode 0x200c failed' in "
                    f"dmesg); if so only an adapter reset clears it, e.g. 'sudo "
                    f"hciconfig {adapter} reset' (or 'sudo hciconfig {adapter} "
                    f"down && sudo hciconfig {adapter} up', or reboot) — "
                    f"restarting bluetoothd is not enough. Will re-try every "
                    f"{int(SCAN_REARM_INTERVAL)}s."
                )
            await self._fail_scanner_start()
            return

        self._scanning = True
        # Give the fresh scanner a full silence budget before the watchdog may judge it.
        self._last_advert = time.monotonic()
        self._start_advert_watchdog()
        if self._scanner_state_callback:
            self._scanner_state_callback(proto.SCANNER_STATE_RUNNING)

    async def _fail_scanner_start(self) -> None:
        """Tear down, report FAILED to the client, and re-arm slowly.

        Shared by both ways a start can fail: an exception from BlueZ, and a
        start that "succeeded" against an adapter that is not powered.
        """
        await self._teardown_scanner()
        self._scanning = False
        if self._scanner_state_callback:
            self._scanner_state_callback(proto.SCANNER_STATE_FAILED)
        self._schedule_scan_rearm()

    async def _adapter_powered(self) -> bool | None:
        """Is the controller actually powered? None when we cannot tell.

        BlueZ accepts a passive-scan request against an unpowered adapter and then
        fails to register the advertisement monitor. That failure only reaches
        bluetoothd's log: bleak's start() returns cleanly and the proxy would report
        RUNNING for a radio that cannot receive. Worse, the attempt can leave BlueZ
        refusing every later passive scan ("Failed to Add Adv Patterns Monitor with
        status 0x0a", busy) even once the adapter is back on. So ask first, and don't
        start a scanner on an adapter that is off.

        Best-effort by design: any failure to ask returns None, and a None
        never blocks a scanner that is otherwise working.
        """
        if MessageBus is None:
            return None
        adapter = self._adapter
        if adapter is None:
            # bleak picks the first powered adapter itself, and raises if there
            # is none, so there is nothing to check (and it need not be hci0).
            return None
        bus = None
        try:
            bus = await asyncio.wait_for(
                MessageBus(bus_type=BusType.SYSTEM).connect(),
                timeout=ADAPTER_POWER_QUERY_TIMEOUT,
            )
            reply = await asyncio.wait_for(
                bus.call(
                    Message(
                        destination="org.bluez",
                        path=f"/org/bluez/{adapter}",
                        interface="org.freedesktop.DBus.Properties",
                        member="Get",
                        signature="ss",
                        body=["org.bluez.Adapter1", "Powered"],
                    )
                ),
                timeout=ADAPTER_POWER_QUERY_TIMEOUT,
            )
            if reply is None or reply.message_type is MessageType.ERROR:
                return None
            return bool(reply.body[0].value)
        except Exception as e:
            logger.debug("Could not read adapter power state: %s", e)
            return None
        finally:
            if bus is not None:
                try:
                    bus.disconnect()
                except Exception:
                    pass

    async def _start_scanner(self, passive: bool) -> None:
        """Create and start a BleakScanner in the given mode."""
        kwargs: dict[str, Any] = {
            "detection_callback": self._detection_callback,
            "scanning_mode": "passive" if passive else "active",
        }
        if passive:
            kwargs["bluez"] = BlueZScannerArgs(
                or_patterns=PASSIVE_SCAN_OR_PATTERNS
            )
        if self._adapter:
            kwargs["adapter"] = self._adapter

        self._scanner = BleakScanner(**kwargs)
        await self._scanner.start()

    async def _start_scanner_with_retry(self, passive: bool) -> None:
        """Start the scanner, making a few gentle attempts on transient errors.

        Before each retry the previous (failed) scanner is torn down so its
        discovery session is released — that, not another raw scan command, is
        what clears a BlueZ "InProgress". Raises the last error if it still
        can't start after the retry budget.
        """
        last_error: Exception | None = None
        for attempt in range(1, SCAN_START_MAX_RETRIES + 1):
            try:
                await self._start_scanner(passive=passive)
                return
            except Exception as e:
                last_error = e
                if attempt >= SCAN_START_MAX_RETRIES:
                    break
                logger.warning(
                    f"BLE scanner start attempt "
                    f"{attempt}/{SCAN_START_MAX_RETRIES} failed ({e}); "
                    f"releasing session and retrying"
                )
                await self._teardown_scanner()
                await asyncio.sleep(SCAN_START_RETRY_DELAY)
        assert last_error is not None
        raise last_error

    async def _teardown_scanner(self) -> None:
        """Best-effort stop of the current scanner to release its session.

        A half-started or stale BleakScanner keeps a BlueZ discovery session
        registered on our D-Bus connection; until it's released, fresh starts
        return "InProgress". Stopping the scanner object is the correct way to
        release it (a `bluetoothctl scan off` from another client cannot).
        """
        scanner = self._scanner
        self._scanner = None
        if scanner is None:
            return
        try:
            await scanner.stop()
        except Exception:
            pass

    def _start_advert_watchdog(self) -> None:
        """Ensure a single watchdog task is checking that advertisements arrive."""
        if self._advert_timeout <= 0:
            return
        if self._advert_watchdog_task is None or self._advert_watchdog_task.done():
            self._advert_watchdog_task = asyncio.ensure_future(
                self._advert_watchdog_loop()
            )

    def _cancel_advert_watchdog(self) -> None:
        task = self._advert_watchdog_task
        self._advert_watchdog_task = None
        if task is not None and not task.done():
            task.cancel()

    async def _advert_watchdog_loop(self) -> None:
        """Tear the scanner down if it stops receiving while claiming to run.

        `start_scanning` sets `_scanning` when StartDiscovery succeeds, which on its own
        leaves a controller that accepted the call and then delivered nothing
        indistinguishable from a healthy one — to this process, to Home Assistant, and to
        anything downstream reading the proxy's scanner state. This is what tells them
        apart.

        On a trip we report FAILED (so the client stops trusting this proxy) and hand
        over to the ordinary re-arm loop rather than restarting here, keeping one recovery
        path instead of two. If the controller is wedged at the HCI level the re-arm will
        keep failing loudly, which is the correct outcome — that needs an adapter reset,
        not a retry.
        """
        try:
            while True:
                await asyncio.sleep(ADVERT_WATCHDOG_INTERVAL)
                if not self._scanning or self._advert_timeout <= 0:
                    continue
                silent_for = time.monotonic() - self._last_advert
                if silent_for < self._advert_timeout:
                    continue
                adapter = self._adapter or "hci0"
                logger.error(
                    f"No BLE advertisement in {int(silent_for)}s while the scanner "
                    f"reported running — the controller has stopped receiving. "
                    f"Tearing the scanner down and re-arming every "
                    f"{int(SCAN_REARM_INTERVAL)}s. If this repeats, {adapter} is wedged "
                    f"and needs an adapter reset (see the start-failure message); "
                    f"--advert-timeout 0 disables this check."
                )
                await self._teardown_scanner()
                self._scanning = False
                if self._scanner_state_callback:
                    self._scanner_state_callback(proto.SCANNER_STATE_FAILED)
                self._schedule_scan_rearm()
                return
        finally:
            # Only clear our own handle: a cancelled watchdog can finish after a
            # restart has already started its replacement.
            if self._advert_watchdog_task is asyncio.current_task():
                self._advert_watchdog_task = None

    def _schedule_scan_rearm(self) -> None:
        """Ensure a single background task is slowly re-arming the scanner."""
        if self._scan_rearm_task is None or self._scan_rearm_task.done():
            self._scan_rearm_task = asyncio.ensure_future(
                self._scan_rearm_loop()
            )

    async def _scan_rearm_loop(self) -> None:
        """Slowly retry scanner start until it succeeds (gentle self-heal).

        One attempt per interval — deliberately not a tight loop: if the
        controller is wedged only an adapter reset will help, and hammering it
        just floods the logs and keeps it busy. This does mean recovery from a
        manual `hciconfig reset` happens within one interval.
        """
        try:
            while not self._scanning:
                await asyncio.sleep(SCAN_REARM_INTERVAL)
                if self._scanning:
                    break
                logger.info("Re-arming BLE scanner after earlier failure")
                await self.start_scanning()
        finally:
            self._scan_rearm_task = None

    def start_bluez_watch(self) -> None:
        """Start watching for bluetoothd restarts; cleanup() stops it."""
        if MessageBus is not None and self._bluez_watch_task is None:
            self._bluez_watch_task = asyncio.ensure_future(
                self._bluez_watch_loop()
            )

    async def _bluez_watch_loop(self) -> None:
        """Notice when a different bluetoothd process has taken over.

        A scanner belongs to the bluetoothd it was started on. When that process is
        replaced, nothing tells us or bleak: the start succeeded long ago and the new
        daemon simply never sends anything. So keep an eye on who owns the org.bluez
        bus name. Every process gets a new one, crash or not, and asking D-Bus needs
        neither advertisements nor an answer from bluetoothd (nor does it start it).
        D-Bus announces a change of owner; the periodic check is only a safety net.
        """
        changed = asyncio.Event()

        def on_message(msg: Message) -> None:
            if msg.member == "NameOwnerChanged":
                changed.set()

        async def ask_dbus(member: str, arg: str) -> Message:
            return await bus.call(
                Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member=member,
                    signature="s",
                    body=[arg],
                )
            )

        bus = None
        try:
            while True:
                try:
                    if bus is None or not bus.connected:
                        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
                        bus.add_message_handler(on_message)
                        await ask_dbus(
                            "AddMatch",
                            "type='signal',sender='org.freedesktop.DBus',"
                            "member='NameOwnerChanged',arg0='org.bluez'",
                        )
                    changed.clear()
                    reply = await ask_dbus("GetNameOwner", "org.bluez")
                    running = reply.message_type is MessageType.METHOD_RETURN
                    await self._check_bluez_owner(reply.body[0] if running else "")
                except Exception as e:
                    logger.warning(
                        f"Cannot check for bluetoothd restarts ({e!r}). "
                        f"Will re-try in {int(BLUEZ_WATCH_INTERVAL)}s."
                    )
                try:
                    await asyncio.wait_for(changed.wait(), BLUEZ_WATCH_INTERVAL)
                except asyncio.TimeoutError:
                    pass
        finally:
            if bus is not None:
                bus.disconnect()

    async def _check_bluez_owner(self, owner: str) -> None:
        """If bluetoothd was replaced, let go of the old one and scan on the new one."""
        previous, self._bluez_owner = self._bluez_owner, owner
        if previous is None or owner == previous:
            return
        if previous:
            logger.error(
                "bluetoothd stopped or restarted: its scanner and connections are gone"
            )
            await self._drop_bluez_state()
        if not owner:
            # Don't re-arm: calling org.bluez would make D-Bus start a daemon that
            # someone may have stopped on purpose. We will see it come back.
            return
        now = time.monotonic()
        if now - self._bluez_recovered_at < SCAN_REARM_INTERVAL:
            logger.warning(
                f"bluetoothd keeps restarting; re-arming the BLE scanner in "
                f"{int(SCAN_REARM_INTERVAL)}s"
            )
            self._schedule_scan_rearm()
            return
        self._bluez_recovered_at = now
        logger.info("bluetoothd is back; re-arming BLE scanner")
        while not await self._adapter_ready():
            if time.monotonic() - now > ADAPTER_READY_TIMEOUT:
                break  # let start_scanning report what is wrong, and re-arm slowly
            await asyncio.sleep(1)
        await self.start_scanning()

    async def _adapter_ready(self) -> bool:
        """Whether bluetoothd has registered and powered the adapter we scan on."""
        if self._adapter:
            return await self._adapter_powered() is True
        try:
            manager = await asyncio.wait_for(
                get_global_bluez_manager(), timeout=ADAPTER_POWER_QUERY_TIMEOUT
            )
            manager.get_default_adapter()
        except Exception:
            return False
        return True

    async def _drop_bluez_state(self) -> None:
        """Forget the scanner and connections that died with bluetoothd."""
        dropped = []
        for address, conn in list(self._connections.items()):
            if address in self._connecting:
                continue  # connect_device() reports the outcome itself
            # Detach the client first, so bleak's own disconnect callback (if it comes)
            # is ignored as stale and HA is told exactly once.
            client, conn.client = conn.client, None
            dropped.append((conn, client))
            del self._connections[address]
            if self._disconnect_callback:
                self._disconnect_callback(address)

        # bleak follows BlueZ through signals, and a crashed daemon sends none: its cache
        # keeps saying "connected", so the next connect would skip BlueZ and report a
        # success that isn't one. There is no public reset, but bleak rebuilds everything
        # when it finds its shared bus closed, so close it.
        try:
            manager = await asyncio.wait_for(
                get_global_bluez_manager(), timeout=ADAPTER_POWER_QUERY_TIMEOUT
            )
            manager._bus.disconnect()
            await manager._bus.wait_for_disconnect()
        except Exception as e:
            logger.warning(f"Could not reset bleak's BlueZ state: {e}")

        for conn, client in dropped:
            if client is not None:
                await conn._disconnect_client(client)

        async with self._scan_lock:
            self._cancel_advert_watchdog()
            await self._teardown_scanner()
            self._scanning = False
            if self._scanner_state_callback:
                self._scanner_state_callback(proto.SCANNER_STATE_FAILED)

    async def _passive_scan_available(self) -> bool:
        """Whether a passive scan may be attempted on this BlueZ stack.

        The BlueZ version is probed only once per process; a negative result
        (old BlueZ, or a previous runtime failure) is cached so we don't keep
        retrying something that can't work.
        """
        if self._passive_unavailable:
            return False
        if not self._passive_checked:
            self._passive_checked = True
            if not await self._bluez_supports_passive():
                self._passive_unavailable = True
                return False
        return True

    async def _bluez_supports_passive(self) -> bool:
        """Check bluetoothd/BlueZ is new enough for passive scanning."""
        version = await _get_bluetoothctl_version()
        if version is None:
            # bluetoothctl unavailable (e.g. a container with only the D-Bus
            # API). Optimistically attempt passive and rely on the runtime
            # failover if it turns out not to work.
            logger.warning(
                "Could not determine BlueZ version; "
                "will attempt passive scanning"
            )
            return True
        major, minor = (int(g) for g in version.groups())
        if (major, minor) < PASSIVE_MIN_BLUEZ_VERSION:
            need_major, need_minor = PASSIVE_MIN_BLUEZ_VERSION
            logger.info(
                f"BlueZ {major}.{minor} does not support passive scanning "
                f"(need >= {need_major}.{need_minor}); using active scanning"
            )
            return False
        return True

    async def stop_scanning(self) -> None:
        """Stop BLE scanning."""
        if not self._scanning or not self._scanner:
            return

        logger.info("Stopping BLE scanner")
        # A deliberate stop (shutdown, or the mode switch in set_scan_mode) must not look
        # like a silent radio to the watchdog.
        self._cancel_advert_watchdog()
        if self._scanner_state_callback:
            self._scanner_state_callback(proto.SCANNER_STATE_STOPPING)

        await self._teardown_scanner()
        self._scanning = False

        if self._scanner_state_callback:
            self._scanner_state_callback(proto.SCANNER_STATE_STOPPED)

    async def set_scan_mode(self, active: bool) -> None:
        """Change scan mode, restarting the scanner if needed."""
        if self._scan_active == active:
            return
        self._scan_active = active
        if self._scanning:
            await self.stop_scanning()
            await self.start_scanning()

    def _handle_disconnect(self, address: int) -> None:
        """Internal disconnect handler."""
        if address in self._connecting:
            # A failed attempt fires the disconnect callback mid-retry. Popping the
            # connection here and telling HA "disconnected" would leave a later
            # successful attempt untracked, so HA's disconnect finds nothing and
            # BlueZ holds the link indefinitely. connect_device() reports the real
            # outcome to HA instead.
            logger.info(
                "Disconnect during connect attempt for %s - left to the retry loop",
                proto.int_to_mac(address),
            )
            return
        conn = self._connections.pop(address, None)
        if conn:
            # Schedule BlueZ cleanup in background
            asyncio.ensure_future(self._bluez_clear_state(conn.mac))
        if self._disconnect_callback:
            self._disconnect_callback(address)

    def _handle_notify(self, address: int, handle: int, data: bytes) -> None:
        """Internal notification handler."""
        if self._notify_callback:
            self._notify_callback(address, handle, data)

    def _connect_backoff_remaining(self, address: int) -> float:
        """Seconds left before another connect to this device is allowed."""
        _, next_ts = self._connect_backoff.get(address, (0, 0.0))
        return max(0.0, next_ts - time.monotonic())

    def _note_connect_failure(
        self, address: int, mac: str, error: Exception | None
    ) -> None:
        """Log a failed connect and extend this device's backoff window."""
        fails = self._connect_backoff.get(address, (0, 0.0))[0] + 1

        if _is_daemon_wedge_error(error):
            # Not fixable from here — bluetoothd needs restarting on the host.
            # Back off hard and say so once, instead of flapping every retry.
            delay = DAEMON_WEDGE_BACKOFF
            if not self._daemon_wedge_logged:
                self._daemon_wedge_logged = True
                adapter = self._adapter or "hci0"
                logger.error(
                    f"Connect to {mac} is failing like bluetoothd is wedged "
                    f"(phantom connection / no D-Bus reply). This usually needs "
                    f"the daemon restarted on the host: 'sudo systemctl restart "
                    f"bluetooth' (if that doesn't help, also reset the adapter: "
                    f"'sudo hciconfig {adapter} reset'). Backing off "
                    f"{int(delay)}s between attempts until it recovers."
                )
        else:
            delay = min(CONNECT_FAIL_BACKOFF_MAX, CONNECT_FAIL_BACKOFF_STEP * fails)

        self._connect_backoff[address] = (fails, time.monotonic() + delay)
        logger.error(
            f"Failed to connect to {mac} after {CONNECT_MAX_RETRIES} attempts: "
            f"{error} (next attempt blocked for {int(delay)}s)"
        )

    async def connect_device(self, address: int) -> tuple[bool, int, int]:
        """Connect to a BLE device.

        Returns (success, mtu, error_code).

        Scanning is left running throughout — BlueZ interleaves discovery and
        connection establishment itself, so there's no need to stop the scanner
        (and toggling it per connect just churns the adapter).
        """
        if len(self._connections) >= self.max_connections:
            logger.warning("No free connection slots")
            return False, 0, -1

        if address in self._connections:
            conn = self._connections[address]
            if conn.connected:
                return True, conn.mtu_size, 0

        if address in self._connecting:
            logger.debug(
                "Connection already in progress for %s",
                proto.int_to_mac(address),
            )
            return False, 0, -1

        mac = proto.int_to_mac(address)

        # Honour the per-device backoff: if recent connects keep failing, don't
        # relay Home Assistant's retries to the controller — that churn is what
        # tips a flaky adapter into a wedge. Fail fast until the window expires.
        remaining = self._connect_backoff_remaining(address)
        if remaining > 0:
            logger.debug(
                "Backing off connect to %s (%.0fs remaining)", mac, remaining
            )
            return False, 0, -1

        self._connecting.add(address)

        try:
            # Look up cached BLEDevice from scanner
            ble_device = self._device_cache.get(mac.upper())

            conn = BLEConnection(
                address, self._handle_disconnect, self._handle_notify
            )
            self._connections[address] = conn

            last_error: Exception | None = None
            for attempt in range(1, CONNECT_MAX_RETRIES + 1):
                try:
                    await conn.connect(ble_device)
                    # Re-track it, in case anything dropped it from the table
                    # during the retries.
                    self._connections[address] = conn
                    # Success clears any backoff and the wedge latch.
                    self._connect_backoff.pop(address, None)
                    self._daemon_wedge_logged = False
                    return True, conn.mtu_size, 0
                except Exception as e:
                    last_error = e
                    err_str = str(e)
                    logger.warning(
                        "Connect attempt %d/%d to %s failed: %s",
                        attempt,
                        CONNECT_MAX_RETRIES,
                        mac,
                        err_str,
                    )
                    if attempt >= CONNECT_MAX_RETRIES:
                        break
                    if _is_daemon_wedge_error(e):
                        # Retrying a wedged daemon just churns (and bluetoothctl
                        # cleanup would hang on NoReply); stop and let the hard
                        # backoff in _note_connect_failure take over.
                        break
                    if "InProgress" in err_str:
                        # BlueZ still has stale state for this device — clear it
                        # and let the always-on scanner re-populate the cache.
                        # Removing a paired device would delete its pairing too.
                        if await self._bluez_is_paired(mac):
                            await self._bluez_clear_state(mac)
                        else:
                            await self._bluez_remove_device(mac)
                            self._device_cache.pop(mac.upper(), None)
                            ble_device = None
                    await asyncio.sleep(CONNECT_RETRY_DELAY)
                    # The scanner stays running, so re-check the cache in case it
                    # (re)discovered the device while we waited.
                    if ble_device is None:
                        ble_device = self._device_cache.get(mac.upper())

            # All retries exhausted — record the failure and arm the backoff.
            self._note_connect_failure(address, mac, last_error)
            self._connections.pop(address, None)
            # Don't leave a half-made link behind in BlueZ (skipped when the
            # daemon is wedged - bluetoothctl would hang).
            if last_error is None or not _is_daemon_wedge_error(last_error):
                await self._bluez_clear_state(mac)
            return False, 0, -1
        finally:
            self._connecting.discard(address)

    async def _bluez_clear_state(self, mac: str) -> None:
        """Disconnect a device in BlueZ to clear stale connection state."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "bluetoothctl", "disconnect", mac,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except Exception:
            pass

    async def _bluez_is_paired(self, mac: str) -> bool:
        """Whether BlueZ holds a pairing for a device; also True when it can't say."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "bluetoothctl", "info", mac,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except Exception:
            return True
        return b"Paired: no" not in out and b"not available" not in out

    async def _bluez_remove_device(self, mac: str) -> None:
        """Remove a device from BlueZ to completely reset its state."""
        await self._bluez_clear_state(mac)
        try:
            proc = await asyncio.create_subprocess_exec(
                "bluetoothctl", "remove", mac,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except Exception:
            pass

    async def disconnect_device(self, address: int) -> None:
        """Disconnect from a BLE device."""
        conn = self._connections.pop(address, None)
        if conn:
            await conn.disconnect()
            # Also clear BlueZ state to prevent InProgress on next connect
            await self._bluez_clear_state(conn.mac)
        else:
            # HA asked for a disconnect we have no record of - make sure BlueZ
            # isn't still holding the link.
            await self._bluez_clear_state(proto.int_to_mac(address))

    async def unpair_device(self, address: int) -> None:
        """Forget a connected device's pairing. The connection ends either way."""
        conn = self._connections.pop(address)
        try:
            await conn.unpair()
        finally:
            # BlueZ forgets the device too, so it has to be discovered again.
            self._device_cache.pop(conn.mac.upper(), None)

    def get_connection(self, address: int) -> BLEConnection | None:
        """Get an active connection by address."""
        conn = self._connections.get(address)
        if conn and conn.connected:
            return conn
        return None

    async def cleanup(self) -> None:
        """Clean up all connections and stop scanning."""
        if self._bluez_watch_task is not None:
            self._bluez_watch_task.cancel()
            self._bluez_watch_task = None
        if self._scan_rearm_task is not None:
            self._scan_rearm_task.cancel()
            self._scan_rearm_task = None
        self._cancel_advert_watchdog()
        for conn in list(self._connections.values()):
            try:
                await conn.disconnect()
            except Exception:
                pass
        self._connections.clear()
        await self.stop_scanning()


def _build_raw_adv_data(adv_data: AdvertisementData) -> bytes:
    """Build raw BLE advertisement data bytes from bleak AdvertisementData.

    Constructs AD structures (length + type + data) for the available data.
    """
    result = bytearray()

    def add(ad_type: int, payload: bytes) -> None:
        # The length is one byte and counts the type too. Extended advertisements can
        # carry more than that; leave such a field out rather than lose the whole
        # advertisement to an exception in the scanner callback.
        if len(payload) < 0xFF:
            result.extend(bytes([len(payload) + 1, ad_type]) + payload)

    # Flags (AD type 0x01)
    # Most BLE devices advertise flags, but bleak doesn't always expose them.
    # We include a generic flags byte.
    result.extend(bytes([2, 0x01, 0x06]))

    # Complete local name (AD type 0x09)
    if adv_data.local_name:
        name_bytes = adv_data.local_name.encode("utf-8")
        if len(name_bytes) + 2 <= 31:
            result.extend(bytes([len(name_bytes) + 1, 0x09]) + name_bytes)

    # Service UUIDs
    if adv_data.service_uuids:
        for uuid_str in adv_data.service_uuids:
            uuid_clean = uuid_str.replace("-", "").lower()
            if len(uuid_clean) == 4:
                # 16-bit UUID (AD type 0x03)
                uuid_bytes = bytes.fromhex(uuid_clean)
                result.extend(
                    bytes([len(uuid_bytes) + 1, 0x03])
                    + uuid_bytes[::-1]
                )
            elif len(uuid_clean) == 32:
                # 128-bit UUID (AD type 0x07)
                uuid_bytes = bytes.fromhex(uuid_clean)
                result.extend(
                    bytes([len(uuid_bytes) + 1, 0x07])
                    + uuid_bytes[::-1]
                )

    # Service data (AD type 0x16 for 16-bit, 0x21 for 128-bit)
    if adv_data.service_data:
        for uuid_str, data in adv_data.service_data.items():
            uuid_clean = uuid_str.replace("-", "").lower()
            if len(uuid_clean) == 8:
                uuid_bytes = bytes.fromhex(uuid_clean)[::-1]
                ad_data_bytes = uuid_bytes + (
                    data if isinstance(data, bytes) else bytes(data)
                )
                add(0x16, ad_data_bytes)
            elif len(uuid_clean) == 32:
                uuid_bytes = bytes.fromhex(uuid_clean)[::-1]
                ad_data_bytes = uuid_bytes + (
                    data if isinstance(data, bytes) else bytes(data)
                )
                add(0x21, ad_data_bytes)

    # Manufacturer data (AD type 0xFF)
    if adv_data.manufacturer_data:
        for company_id, data in adv_data.manufacturer_data.items():
            mfr_bytes = (
                company_id.to_bytes(2, "little")
                + (data if isinstance(data, bytes) else bytes(data))
            )
            add(0xFF, mfr_bytes)

    return bytes(result)

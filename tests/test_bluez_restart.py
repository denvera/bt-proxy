"""A scanner does not survive bluetoothd: re-arm it when the daemon is replaced.

The scanner belongs to the bluetoothd it was started on. After a restart it never
delivers again, while the proxy goes on reporting RUNNING (issue #15). A crash sends no
signals either, so links that died with the daemon stay "connected" as well.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from bt_proxy import ble_manager, proto

pytestmark = pytest.mark.asyncio

ADDRESS = 0xAABBCCDDEEFF


class FakeBluez:
    """bluetoothd as the proxy sees it: a bus name owner and maybe an adapter."""

    def __init__(self):
        self.owner = ":1.1"
        self.adapter_ready = True
        self.bus_available = True
        self.signals = True
        self.handlers: list = []
        self.starts: list[tuple[str, str]] = []  # (owner, scanning mode)
        self.scanners: list = []
        self.bleak_resets = 0

    def restart(self, owner: str, adapter_ready: bool = True) -> None:
        self.owner = owner
        self.adapter_ready = adapter_ready
        if self.signals:
            for handler in self.handlers:
                handler(SimpleNamespace(member="NameOwnerChanged"))

    @property
    def receiving(self) -> int:
        """Scanners that the running bluetoothd actually serves."""
        return sum(s.owner == self.owner for s in self.scanners)


@pytest.fixture
def bluez(monkeypatch):
    fake = FakeBluez()

    class FakeBus:
        def __init__(self, *args, **kwargs):
            self.connected = True

        async def connect(self):
            if not fake.bus_available:
                raise FileNotFoundError("no system bus")
            return self

        def add_message_handler(self, handler):
            fake.handlers.append(handler)

        async def call(self, msg):
            kind = ble_manager.MessageType
            if msg.member == "AddMatch":
                return SimpleNamespace(message_type=kind.METHOD_RETURN, body=[])
            assert msg.member == "GetNameOwner"
            if fake.owner:
                return SimpleNamespace(
                    message_type=kind.METHOD_RETURN, body=[fake.owner]
                )
            return SimpleNamespace(message_type=kind.ERROR, body=["no owner"])

        def disconnect(self):
            self.connected = False

    class FakeScanner:
        def __init__(self, detection_callback, scanning_mode, **kwargs):
            self.mode = scanning_mode

        async def start(self):
            fake.starts.append((fake.owner, self.mode))
            await asyncio.sleep(0.01)
            if not fake.owner or not fake.adapter_ready:
                raise ble_manager.BleakError("adapter 'hci0' not found")
            self.owner = fake.owner
            fake.scanners.append(self)

        async def stop(self):
            fake.scanners.remove(self)
            if self.owner != fake.owner:
                raise ble_manager.BleakError("No discovery started")

    class BleakBus:
        def disconnect(self):
            fake.bleak_resets += 1

        async def wait_for_disconnect(self):
            pass

    class BleakManager:
        _bus = BleakBus()

        def get_default_adapter(self):
            if not fake.adapter_ready:
                raise ble_manager.BleakError("No Bluetooth adapters found.")

    async def bleak_manager():
        return BleakManager()

    async def supports_passive(self):
        return True

    monkeypatch.setattr(ble_manager, "MessageBus", FakeBus)
    monkeypatch.setattr(ble_manager, "BleakScanner", FakeScanner)
    monkeypatch.setattr(ble_manager, "get_global_bluez_manager", bleak_manager)
    monkeypatch.setattr(
        ble_manager.BLEManager, "_bluez_supports_passive", supports_passive
    )
    monkeypatch.setattr(ble_manager, "SCAN_START_RETRY_DELAY", 0.01)
    return fake


@pytest.fixture
def states(manager):
    seen: list[int] = []
    manager.dropped = []
    manager.set_callbacks(
        on_advertisement=lambda *a: None,
        on_disconnect=manager.dropped.append,
        on_notify=lambda *a: None,
        on_scanner_state=seen.append,
    )
    return seen


async def start(manager) -> None:
    manager.start_bluez_watch()
    await manager.start_scanning()
    await asyncio.sleep(0.03)  # let the watch see the current owner


async def until(condition) -> None:
    for _ in range(300):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not met in time")


async def test_scanner_is_re_armed_on_the_new_bluetoothd(manager, bluez, states):
    await start(manager)
    assert bluez.receiving == 1

    bluez.restart(":1.2")
    await until(lambda: bluez.receiving == 1 and manager._scanning)

    assert states[-3:] == [
        proto.SCANNER_STATE_FAILED,
        proto.SCANNER_STATE_STARTING,
        proto.SCANNER_STATE_RUNNING,
    ]
    assert len(bluez.scanners) == 1, "the old scanner was not released"
    await manager.cleanup()


async def test_waits_for_the_adapter_and_keeps_passive_mode(manager, bluez, states):
    """bluetoothd owns its name before it has an adapter. Starting too early would
    fail, and could write off passive scanning for the rest of the process."""
    manager._scan_active = False
    await start(manager)

    bluez.restart(":1.2", adapter_ready=False)
    await until(lambda: bluez.bleak_resets)
    await asyncio.sleep(0.1)
    assert (":1.2", "passive") not in bluez.starts
    bluez.adapter_ready = True
    await until(lambda: bluez.receiving == 1)

    assert bluez.starts == [(":1.1", "passive"), (":1.2", "passive")]
    assert not manager._passive_unavailable
    await manager.cleanup()


async def test_dead_connections_free_their_slot_and_are_reported_once(
    manager, bluez, states, fake_bleak
):
    await start(manager)
    assert (await manager.connect_device(ADDRESS))[0]
    client = fake_bleak.instances[-1]

    bluez.restart(":1.2")
    await until(lambda: bluez.receiving == 1)

    assert manager.dropped == [ADDRESS]
    assert manager.free_connections == manager.max_connections
    assert client.disconnect_calls == 1, "the client's bus was not released"
    assert bluez.bleak_resets == 1, "bleak would still call the device connected"
    await manager.cleanup()


async def test_stopped_bluetoothd_is_left_alone_until_it_returns(
    manager, bluez, states
):
    """Calling org.bluez would make D-Bus start what someone may have stopped."""
    await start(manager)

    bluez.restart("")
    await until(lambda: states[-1] == proto.SCANNER_STATE_FAILED)
    await asyncio.sleep(0.05)
    assert manager._scan_rearm_task is None
    assert len(bluez.starts) == 1

    bluez.restart(":1.2")
    await until(lambda: bluez.receiving == 1)
    await manager.cleanup()


async def test_crash_loop_is_left_to_the_slow_re_arm(manager, bluez, states):
    await start(manager)
    bluez.restart(":1.2")
    await until(lambda: bluez.receiving == 1)

    for n in range(3, 8):
        bluez.restart(f":1.{n}")
        await asyncio.sleep(0.05)

    assert len(bluez.starts) == 2, "hammered a crashing bluetoothd"
    assert manager._scan_rearm_task is not None
    await manager.cleanup()


async def test_overlapping_starts_leave_one_scanner(manager, bluez, states):
    """set_scan_mode, the re-arm loop and a restart may all want to start."""
    await asyncio.gather(*(manager.start_scanning() for _ in range(3)))

    assert len(bluez.scanners) == 1
    await manager.cleanup()


async def test_watch_survives_a_missing_system_bus_and_a_missed_signal(
    manager, bluez, states, monkeypatch
):
    monkeypatch.setattr(ble_manager, "BLUEZ_WATCH_INTERVAL", 0.02)
    bluez.signals = False
    bluez.bus_available = False
    await start(manager)
    bluez.bus_available = True
    await until(lambda: manager._bluez_owner == ":1.1")

    bluez.restart(":1.2")
    await until(lambda: bluez.receiving == 1)
    await manager.cleanup()

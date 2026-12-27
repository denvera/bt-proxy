"""Main entry point for the Bluetooth Proxy."""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import fcntl
import ipaddress
import logging
import os
import signal
import socket
import struct
import subprocess

from dbus_fast import BusType, Message, MessageType
from dbus_fast.aio import MessageBus
from zeroconf import IPVersion
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

from . import EMULATED_ESPHOME_VERSION
from .api_server import APIServer
from .ble_manager import ADVERT_SILENCE_TIMEOUT, BLEManager
from .noise import API_ENCRYPTION_NAME

logger = logging.getLogger(__name__)

UNKNOWN_MAC = "00:00:00:00:00:00"
BT_MAC_RETRY_INTERVAL = 5.0
BT_MAC_QUERY_TIMEOUT = 5.0

#: Production-preferred way to supply the key: a CLI flag is visible in `ps`.
ENCRYPTION_KEY_ENV_VAR = "BT_PROXY_ENCRYPTION_KEY"

KEY_LENGTH = 32
_HOWTO = "Generate one with: openssl rand -base64 32"

UNENCRYPTED_WARNING = (
    "Running WITHOUT encryption. Any device on this network can connect to "
    "this proxy, control your Bluetooth adapter, read and write arbitrary "
    "GATT characteristics on nearby devices, and receive a live feed of every "
    "BLE advertisement in range. Set --encryption-key (or the "
    f"{ENCRYPTION_KEY_ENV_VAR} environment variable) to enable Noise "
    "encryption. Unauthenticated operation is DEPRECATED and will become "
    "opt-in in 2.0."
)


def resolve_bind(bind: str) -> str:
    """Resolve an IPv4 address or Linux interface's primary IPv4 at startup."""
    try:
        address = ipaddress.ip_address(bind)
    except ValueError:
        try:
            socket.if_nametoindex(bind)
        except OSError as exc:
            raise ValueError(
                f"{bind!r} is not a valid IP address or an existing interface"
            ) from exc

        # Linux SIOCGIFADDR returns the interface's primary IPv4 address.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                result = fcntl.ioctl(
                    sock.fileno(), 0x8915, struct.pack("256s", bind.encode())
                )
            except OSError as exc:
                raise ValueError(
                    f"Cannot get IPv4 address for interface {bind!r}: {exc}"
                ) from exc
        address = ipaddress.IPv4Address(result[20:24])

    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("--bind supports IPv4 addresses only")
    if (
        address.is_unspecified
        or address.is_multicast
        or str(address) == "255.255.255.255"
    ):
        raise ValueError("--bind requires a specific local unicast IPv4 address")

    # Reject unavailable addresses before waiting for Bluetooth or advertising.
    local_ip = str(address)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((local_ip, 0))
        except OSError as exc:
            raise ValueError(f"Cannot bind to {local_ip}: {exc}") from exc
    return local_ip


def load_encryption_key(cli_value: str | None) -> bytes | None:
    """Resolve and validate the Noise PSK.

    Returns the 32 raw key bytes, or ``None`` when no key is configured (the
    deprecated, backwards-compatible plaintext mode).

    The CLI value takes precedence over the environment variable. A malformed
    or wrong-length key raises :class:`SystemExit` -- it never degrades to
    plaintext, because an operator who fat-fingered their key would otherwise
    believe they were protected while exposing full Bluetooth control to the
    network.

    The key material is never included in any message raised or logged here.
    """
    raw_b64 = cli_value or os.environ.get(ENCRYPTION_KEY_ENV_VAR)
    if not raw_b64:
        return None

    try:
        key = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as err:
        # Note: neither the key nor the underlying exception text (which can
        # quote the input) is interpolated into the message.
        raise SystemExit(
            "Encryption key is not valid base64 "
            f"(--encryption-key / {ENCRYPTION_KEY_ENV_VAR}). {_HOWTO}"
        ) from err

    if len(key) != KEY_LENGTH:
        raise SystemExit(
            "Encryption key must decode to exactly "
            f"{KEY_LENGTH} bytes, got {len(key)} "
            f"(--encryption-key / {ENCRYPTION_KEY_ENV_VAR}). {_HOWTO}"
        )

    return key


def warn_if_unencrypted(key: bytes | None) -> None:
    """Emit the startup deprecation warning when running in plaintext mode."""
    if key is None:
        logger.warning(UNENCRYPTED_WARNING)


def get_local_ip() -> str:
    """Get the primary local IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_bt_mac(adapter: str | None = None) -> str:
    """Get the MAC address of bluetoothd's default controller.

    Only meaningful without ``--adapter``: ``bluetoothctl show`` reports the
    *default* controller, which on a host with several radios is not
    necessarily the one bt-proxy scans with. For a named adapter use
    :func:`get_adapter_mac`.
    """
    try:
        result = subprocess.run(
            ["bluetoothctl", "show"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("Controller") and ":" in line:
                parts = line.split()
                if len(parts) >= 2:
                    return parts[1]
    except Exception:
        pass

    # Fall back to reading from sysfs
    try:
        with open("/sys/class/bluetooth/hci0/address") as f:
            return f.read().strip().upper()
    except Exception:
        return UNKNOWN_MAC


async def get_adapter_mac(adapter: str) -> str:
    """Get the address of the named BlueZ adapter (e.g. ``hci1``) over D-Bus.

    Returns UNKNOWN_MAC while bluetoothd or that adapter is not available, so
    the caller keeps waiting for *this* adapter instead of falling back to
    another controller (which would hand Home Assistant a different identity).
    """
    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    except OSError:
        # The system bus socket can be missing or refuse us at runtime (e.g.
        # not mounted into a container yet); there is nothing to check first.
        return UNKNOWN_MAC
    try:
        reply = await bus.call(
            Message(
                destination="org.bluez",
                path=f"/org/bluez/{adapter}",
                interface="org.freedesktop.DBus.Properties",
                member="Get",
                signature="ss",
                body=["org.bluez.Adapter1", "Address"],
            )
        )
    finally:
        bus.disconnect()
    if reply is None or reply.message_type != MessageType.METHOD_RETURN:
        # bluetoothd not running, or it does not know this adapter (yet)
        return UNKNOWN_MAC
    return str(reply.body[0].value).upper()


async def read_bt_mac(adapter: str | None = None) -> str:
    """MAC that identifies this proxy: the named adapter's, else the default's."""
    if adapter:
        try:
            return await asyncio.wait_for(
                get_adapter_mac(adapter), timeout=BT_MAC_QUERY_TIMEOUT
            )
        except asyncio.TimeoutError:
            # A wedged bluetoothd never replies; let the caller warn and retry.
            return UNKNOWN_MAC
    return get_bt_mac()


async def wait_for_bt_mac(adapter: str | None = None) -> str:
    """Block until the adapter MAC can be read.

    The MAC is the device identity Home Assistant stores, so starting before
    bluetoothd / the adapter is up and advertising 00:00:00:00:00:00 makes HA
    flag the proxy as a conflicting device. With ``--adapter`` it waits for
    that adapter's own address: on a host with several controllers, the
    default controller's MAC would make HA reject the proxy (issue #14).
    """
    mac = await read_bt_mac(adapter)
    if mac != UNKNOWN_MAC:
        return mac
    logger.warning(
        f"Bluetooth adapter {adapter or '(default)'} MAC not available yet (is "
        f"bluetoothd running and the adapter present and powered?); retrying "
        f"every {int(BT_MAC_RETRY_INTERVAL)}s"
    )
    while mac == UNKNOWN_MAC:
        await asyncio.sleep(BT_MAC_RETRY_INTERVAL)
        mac = await read_bt_mac(adapter)
    return mac


async def register_mdns(
    name: str,
    port: int,
    mac: str,
    bind_address: str | None = None,
    encrypted: bool = False,
) -> tuple[AsyncZeroconf, AsyncServiceInfo]:
    """Register the service via mDNS so Home Assistant can discover it.

    When ``encrypted`` is set, the ``api_encryption`` TXT property advertises
    the Noise protocol name, which is how Home Assistant knows to ask for the
    encryption key. With no key it keeps its historical empty value.
    """
    local_ip = bind_address if bind_address is not None else get_local_ip()
    logger.info("Advertising mDNS on %s:%d", local_ip, port)

    # ESPHome devices advertise as _esphomelib._tcp.local.
    info = AsyncServiceInfo(
        "_esphomelib._tcp.local.",
        f"{name}._esphomelib._tcp.local.",
        addresses=[socket.inet_aton(local_ip)],
        port=port,
        properties={
            "version": EMULATED_ESPHOME_VERSION,
            "mac": mac.replace(":", "").lower(),
            "platform": "linux",
            "network": "wifi",
            "api_encryption": API_ENCRYPTION_NAME if encrypted else "",
        },
        server=f"{name}.local.",
    )

    if bind_address is None:
        zc = AsyncZeroconf(ip_version=IPVersion.V4Only)
    else:
        zc = AsyncZeroconf(interfaces=[bind_address], ip_version=IPVersion.V4Only)
    await zc.async_register_service(info)
    return zc, info


async def async_main(args: argparse.Namespace, encryption_key: bytes | None) -> None:
    """Async main entry point."""
    if args.bind_address is not None:
        logger.info("Network bind: %s -> %s", args.bind, args.bind_address)
    bt_mac = await wait_for_bt_mac(args.adapter)
    logger.info("Bluetooth MAC: %s", bt_mac)

    ble_manager = BLEManager(
        max_connections=args.max_connections,
        adapter=args.adapter,
        advert_timeout=args.advert_timeout,
    )

    server = APIServer(
        ble_manager=ble_manager,
        name=args.name,
        friendly_name=args.friendly_name,
        mac_address=bt_mac,
        bt_mac_address=bt_mac,
        port=args.port,
        host=args.bind_address or "0.0.0.0",
        encryption_key=encryption_key,
    )

    # Register mDNS
    zc, service_info = await register_mdns(
        args.name,
        args.port,
        bt_mac,
        args.bind_address,
        encrypted=encryption_key is not None,
    )

    # Start BLE scanning, and keep it going when bluetoothd restarts
    ble_manager.start_bluez_watch()
    await ble_manager.start_scanning()

    # Start API server
    await server.start()

    # Wait for shutdown signal
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    logger.info("Bluetooth Proxy '%s' is running", args.name)
    await stop_event.wait()

    # Cleanup
    logger.info("Shutting down...")
    await server.stop()
    await ble_manager.cleanup()
    await zc.async_unregister_service(service_info)
    await zc.async_close()
    logger.info("Shutdown complete")


def _env_default(env_var: str, fallback: str | None) -> str | None:
    """Return the environment value for ``env_var`` if set and non-empty.

    Used for options that may legitimately contain spaces (the device name and
    friendly name): a value set via the service's EnvironmentFile reaches us as
    a single environment variable, so it is immune to the shell/systemd
    word-splitting that mangles a multi-word value passed through a single
    argument string like ``$BT_PROXY_ARGS``.
    """
    value = os.environ.get(env_var)
    return value if value else fallback


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser.

    String options that may contain spaces fall back to environment variables
    (name -> BT_PROXY_NAME, friendly name -> BT_PROXY_FRIENDLY_NAME) so a
    deployment can set them without fighting word-splitting. Explicit CLI flags
    still win over the environment.
    """
    parser = argparse.ArgumentParser(
        description="ESPHome-compatible Bluetooth Proxy for Raspberry Pi"
    )
    parser.add_argument(
        "--advert-timeout",
        type=float,
        default=ADVERT_SILENCE_TIMEOUT,
        help=(
            "Restart the scanner after this many seconds without any "
            "advertisement, even though it reports running (e.g. 300). Leave it "
            "off where long silences are normal. Default: 0 (off)."
        ),
    )
    parser.add_argument(
        "--name",
        default=_env_default("BT_PROXY_NAME", "bt-proxy"),
        help="Device name (env: BT_PROXY_NAME; default: bt-proxy)",
    )
    parser.add_argument(
        "--friendly-name",
        default=_env_default("BT_PROXY_FRIENDLY_NAME", "Bluetooth Proxy"),
        help=(
            "Friendly name; may contain spaces (env: BT_PROXY_FRIENDLY_NAME; "
            "default: Bluetooth Proxy)"
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(_env_default("BT_PROXY_PORT", "6053")),
        help="API server port (env: BT_PROXY_PORT; default: 6053)",
    )
    parser.add_argument(
        "--bind",
        default=None,
        metavar="IPV4_OR_INTERFACE",
        help=(
            "Bind the API and mDNS to an IPv4 address or Linux interface "
            "(e.g. 10.5.1.5 or enp3s0). Interface names use their primary IPv4 "
            "at startup. Default: all IPv4 interfaces."
        ),
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=3,
        help="Max concurrent BLE connections (default: 3)",
    )
    parser.add_argument(
        "--adapter",
        default=_env_default("BT_PROXY_ADAPTER", None),
        help=(
            "Bluetooth adapter (e.g. hci0; env: BT_PROXY_ADAPTER). "
            "Uses default if not specified."
        ),
    )
    parser.add_argument(
        "--encryption-key",
        default=None,
        help=(
            "Base64-encoded 32-byte Noise pre-shared key, the same value used "
            "in the Home Assistant integration. Generate one with "
            "'openssl rand -base64 32'. Falls back to the "
            f"{ENCRYPTION_KEY_ENV_VAR} environment variable, which is "
            "preferred in production because a CLI flag is visible in 'ps' "
            "output. If unset, the API is served unencrypted (DEPRECATED)."
        ),
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Log level (default: INFO)",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.bind_address = resolve_bind(args.bind) if args.bind is not None else None
    except ValueError as exc:
        parser.error(str(exc))

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    # Validate before anything binds a socket: a bad key is fatal, never a
    # silent downgrade to plaintext.
    encryption_key = load_encryption_key(args.encryption_key)
    if encryption_key is not None:
        logger.info("API encryption enabled (%s)", API_ENCRYPTION_NAME)
    warn_if_unencrypted(encryption_key)  # self-guards; a no-op when a key is set

    asyncio.run(async_main(args, encryption_key))


if __name__ == "__main__":
    main()

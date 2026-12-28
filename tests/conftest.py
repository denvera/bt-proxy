"""Test fixtures: a fake BleakClient, so the connection lifecycle can be
exercised without a radio, and helpers for talking to a real API server.

The fake stands in for BlueZ. The behaviour under test is entirely in
bt_proxy's bookkeeping — who asked for a link, and whether it is still wanted
by the time it is established — so a fake that can be told to fail the first N
attempts, or to take a while, is enough to reproduce every race that matters.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable
from unittest.mock import AsyncMock, MagicMock

import pytest

from bt_proxy import api_server

#: A fixed 32-byte Noise PSK used across the tests.
PSK = bytes(range(32))


class FakeBleakClient:
    """Minimal stand-in for bleak's client.

    Class attributes steer every instance, which is what the tests set: how
    many connects fail before one succeeds, and how long each takes.
    """

    #: connects that raise before one is allowed to succeed
    fail_first: int = 0
    #: seconds each connect attempt takes
    connect_delay: float = 0.0
    #: every instance created, in order, for assertions
    instances: list["FakeBleakClient"] = []
    #: raised by pair(), when set
    pair_error: Exception | None = None
    #: how many connect() calls have been made across all instances
    attempts: int = 0
    #: when set, a connect that is about to succeed blocks here first. Lets a
    #: test hold the radio mid-connect and act while it is in flight, which is
    #: the only way to reproduce the race deterministically rather than by
    #: sleeping and hoping.
    gate: asyncio.Event | None = None

    def __init__(
        self,
        target: Any,
        disconnected_callback: Callable[[Any], None] | None = None,
        timeout: float = 10.0,
    ):
        self.target = target
        self._connected = False
        self._disconnected_callback = disconnected_callback
        self.disconnect_calls = 0
        self.paired = False
        # bt_proxy reads the MTU off the backend; there is no _acquire_mtu here,
        # so the best-effort branch is skipped and this value is taken as-is.
        self._mtu_size = 23
        FakeBleakClient.instances.append(self)

    @classmethod
    def reset(cls) -> None:
        cls.fail_first = 0
        cls.connect_delay = 0.0
        cls.pair_error = None
        cls.instances = []
        cls.attempts = 0
        cls.gate = None

    @classmethod
    async def wait_for_attempt(cls, n: int) -> None:
        """Block until the nth connect() call has begun."""
        for _ in range(2000):
            if cls.attempts >= n:
                return
            await asyncio.sleep(0.001)
        raise AssertionError(
            f"only {cls.attempts} connect attempts were made, wanted {n}"
        )

    @property
    def is_connected(self) -> bool:
        return self._connected

    async def connect(self) -> None:
        FakeBleakClient.attempts += 1
        if self.connect_delay:
            await asyncio.sleep(self.connect_delay)
        if FakeBleakClient.attempts <= FakeBleakClient.fail_first:
            raise RuntimeError(
                f"fake connect failure {FakeBleakClient.attempts}"
            )
        if FakeBleakClient.gate is not None:
            # Held mid-connect: the radio is committed, nothing has returned.
            await FakeBleakClient.gate.wait()
        self._connected = True

    async def disconnect(self) -> None:
        self.disconnect_calls += 1
        was_connected = self._connected
        self._connected = False
        if was_connected and self._disconnected_callback:
            self._disconnected_callback(self)


    async def pair(self) -> None:
        if self.pair_error is not None:
            raise self.pair_error
        self.paired = True

    async def unpair(self) -> None:
        """Removing a device from BlueZ drops its link, like a remote disconnect."""
        self.paired = self._connected = False
        if self._disconnected_callback:
            self._disconnected_callback(self)


@pytest.fixture
def fake_bleak(monkeypatch):
    """Swap bleak's client for the fake, and neuter the bluetoothctl helpers.

    _bluez_clear_state shells out to bluetoothctl, which is neither present nor
    meaningful here; left alone it would only add subprocess noise to results
    that are about bookkeeping.
    """
    from bt_proxy import ble_manager

    FakeBleakClient.reset()
    monkeypatch.setattr(ble_manager, "BleakClient", FakeBleakClient)

    async def _noop(self, mac):  # noqa: ANN001
        return None

    monkeypatch.setattr(ble_manager.BLEManager, "_bluez_clear_state", _noop)
    monkeypatch.setattr(ble_manager.BLEManager, "_bluez_remove_device", _noop)
    return FakeBleakClient


@pytest.fixture
def manager(fake_bleak):
    from bt_proxy.ble_manager import BLEManager

    return BLEManager(max_connections=3)


def make_ble() -> MagicMock:
    """A BLEManager stand-in with spies on the radio-driving methods."""
    ble = MagicMock()
    ble.set_callbacks = MagicMock()
    ble.connect_device = AsyncMock(return_value=(False, 0, 0))
    ble.disconnect_device = AsyncMock()
    ble.set_scan_mode = AsyncMock()
    ble.get_connection = MagicMock(return_value=None)
    ble.free_connections = 3
    ble.max_connections = 3
    ble.allocated_addresses = []
    ble._scanning = True
    ble._effective_scan_active = True
    ble._scan_active = True
    return ble


async def start_server(ble=None, encryption_key=None):
    """Start an APIServer on an ephemeral port; return (server, port).

    ``ble`` defaults to a fresh :func:`make_ble` mock.
    """
    ble = ble if ble is not None else make_ble()
    kwargs = {}
    if encryption_key is not None:
        kwargs["encryption_key"] = encryption_key
    server = api_server.APIServer(
        ble,
        name="bt-proxy",
        mac_address="AA:BB:CC:DD:EE:FF",
        bt_mac_address="AA:BB:CC:DD:EE:FF",
        port=0,
        **kwargs,
    )
    await server.start()
    port = server._server.sockets[0].getsockname()[1]
    return server, port


async def read_varint(reader) -> int:
    result = 0
    shift = 0
    while True:
        b = (await reader.readexactly(1))[0]
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result
        shift += 7


async def read_one_plaintext(reader) -> tuple[int, bytes]:
    """Read a single 0x00-framed plaintext message from a raw socket."""
    preamble = await reader.readexactly(1)
    assert preamble == b"\x00"
    data_length = await read_varint(reader)
    msg_type = await read_varint(reader)
    data = await reader.readexactly(data_length) if data_length else b""
    return msg_type, data

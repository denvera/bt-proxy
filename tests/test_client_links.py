"""What a client leaves behind: links, half-open connections and odd advertisements."""

from __future__ import annotations

import asyncio
import errno
from types import SimpleNamespace

import pytest
from aioesphomeapi import APIClient
from conftest import PSK, start_server

from bt_proxy import api_server
from bt_proxy.ble_manager import _build_raw_adv_data

pytestmark = pytest.mark.asyncio

ADDRESS = 0xC0D63C489B11


@pytest.fixture
async def proxy(manager):
    server, port = await start_server(ble=manager)
    clients = []

    async def client() -> APIClient:
        c = APIClient("127.0.0.1", port, None)
        clients.append(c)
        await c.connect(login=True)
        return c

    yield SimpleNamespace(server=server, port=port, client=client, ble=manager)
    for c in clients:
        await c.disconnect(force=True)
    await server.stop()


async def open_link(client: APIClient) -> None:
    info = await client.device_info()
    await client.bluetooth_device_connect(
        ADDRESS,
        lambda *args: None,
        feature_flags=info.bluetooth_proxy_feature_flags_compat(client.api_version),
        address_type=0,
    )


async def until(condition) -> None:
    for _ in range(300):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not met in time")


async def test_link_ends_when_its_client_vanishes(proxy, fake_bleak):
    client = await proxy.client()
    await open_link(client)
    assert proxy.ble.free_connections == 2

    await client.disconnect(force=True)  # drops the socket without a goodbye

    await until(lambda: proxy.ble.free_connections == 3)
    assert not fake_bleak.instances[-1].is_connected


async def test_link_taken_over_by_a_new_connection_survives_the_old_one(
    proxy, fake_bleak
):
    """Home Assistant can be back before its old connection is known to be dead."""
    old, new = await proxy.client(), await proxy.client()
    await open_link(old)
    await open_link(new)

    await old.disconnect(force=True)
    await until(lambda: len(proxy.server._connections) == 1)
    assert fake_bleak.instances[-1].is_connected

    await new.disconnect(force=True)
    await until(lambda: proxy.ble.free_connections == 3)
    assert not fake_bleak.instances[-1].is_connected


async def test_link_the_client_closed_itself_is_not_closed_again(proxy, monkeypatch):
    client = await proxy.client()
    await open_link(client)
    await client.bluetooth_device_disconnect(ADDRESS)
    closed = []

    async def disconnect_device(address):
        closed.append(address)

    monkeypatch.setattr(proxy.ble, "disconnect_device", disconnect_device)
    await client.disconnect(force=True)
    await until(lambda: not proxy.server._connections)
    assert closed == []


async def test_new_link_waits_for_the_old_one_to_be_released(
    proxy, fake_bleak, monkeypatch
):
    """disconnect_device ends with a bluetoothctl disconnect, which would hit it."""
    releasing, finish = asyncio.Event(), asyncio.Event()

    async def slow_clear(mac):
        releasing.set()
        await finish.wait()

    old, new = await proxy.client(), await proxy.client()
    await open_link(old)
    monkeypatch.setattr(proxy.ble, "_bluez_clear_state", slow_clear)
    await old.disconnect(force=True)
    await asyncio.wait_for(releasing.wait(), 2)

    connecting = asyncio.create_task(open_link(new))
    await asyncio.sleep(0.1)
    assert fake_bleak.attempts == 1, "connected while the release was still running"
    finish.set()
    await connecting
    assert fake_bleak.instances[-1].is_connected


@pytest.mark.parametrize("sent", [b"", b"\x00", b"\x01"])
async def test_client_that_says_nothing_is_dropped(proxy, monkeypatch, sent):
    monkeypatch.setattr(api_server, "HANDSHAKE_TIMEOUT", 0.05)
    if sent == b"\x01":  # half a Noise hello
        proxy.server.encryption_key = PSK
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    writer.write(sent)

    assert await asyncio.wait_for(reader.read(), 2) == b""

    await until(lambda: not proxy.server._connections)
    writer.close()


async def test_vanished_client_is_not_called_silent(proxy, caplog):
    """TCP giving up on a client raises TimeoutError too."""
    await proxy.client()
    proxy.server._connections[0].reader.set_exception(
        TimeoutError(errno.ETIMEDOUT, "Connection timed out")
    )
    await until(lambda: not proxy.server._connections)
    assert "said nothing" not in caplog.text


async def test_introduced_client_may_be_quiet(proxy, monkeypatch):
    monkeypatch.setattr(api_server, "HANDSHAKE_TIMEOUT", 0.05)
    client = await proxy.client()
    await asyncio.sleep(0.2)
    await asyncio.wait_for(client.device_info(), 2)


@pytest.mark.parametrize("size, kept", [(252, True), (253, False)])
async def test_oversized_field_does_not_lose_the_advertisement(size, kept):
    raw = _build_raw_adv_data(
        SimpleNamespace(
            local_name="sensor",
            service_uuids=[],
            service_data={"0000fe95-0000-1000-8000-00805f9b34fb": b"y" * 300},
            manufacturer_data={0x004C: b"x" * size},
        )
    )
    assert b"sensor" in raw
    assert (b"x" * size in raw) is kept
    assert b"yyy" not in raw

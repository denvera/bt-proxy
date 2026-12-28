"""Pairing, as the real ESPHome client asks for it."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from aioesphomeapi import APIClient, BluetoothProxyFeature
from bleak.exc import BleakError
from conftest import start_server

from bt_proxy import ble_manager
from bt_proxy.api_server import GATT_ERROR, GATT_NOT_CONNECTED

pytestmark = pytest.mark.asyncio

ADDRESS = 0xC0D63C489B11


@pytest.fixture
async def client(manager):
    server, port = await start_server(ble=manager)
    client = APIClient("127.0.0.1", port, None)
    await client.connect(login=True)
    yield client
    await client.disconnect(force=True)
    await server.stop()


async def open_link(client: APIClient) -> list[bool]:
    """Connect to the device; returns the connection states reported from then on."""
    states: list[bool] = []
    info = await client.device_info()
    await client.bluetooth_device_connect(
        ADDRESS,
        lambda connected, mtu, error: states.append(connected),
        feature_flags=info.bluetooth_proxy_feature_flags_compat(client.api_version),
        address_type=0,
    )
    return states


async def test_pairing_is_offered(client):
    info = await client.device_info()
    flags = info.bluetooth_proxy_feature_flags_compat(client.api_version)
    assert flags & BluetoothProxyFeature.PAIRING


async def test_pair(client, fake_bleak):
    await open_link(client)
    response = await client.bluetooth_device_pair(ADDRESS)
    assert (response.paired, response.error) == (True, 0)
    assert fake_bleak.instances[-1].paired


async def test_refused_pairing_ends_the_connection(
    client, manager, fake_bleak, caplog
):
    """BlueZ leaves it hanging. The reply still has to come before the disconnect."""
    states = await open_link(client)
    fake_bleak.pair_error = BleakError("AuthenticationFailed")
    response = await client.bluetooth_device_pair(ADDRESS)
    assert (response.paired, response.error) == (False, GATT_ERROR)
    assert "AuthenticationFailed" in caplog.text
    await asyncio.sleep(0.05)
    assert states == [True, False]
    assert manager.free_connections == 3


@pytest.mark.parametrize("error", [None, BleakError("AuthenticationFailed")])
@pytest.mark.parametrize("pairable", [True, False])
async def test_bluez_is_set_up_for_pairing_and_back(
    manager, fake_bleak, monkeypatch, pairable, error
):
    log = []

    class Bus:
        def __init__(self, name="own", **kwargs):
            self.name = name

        async def connect(self):
            return self

        async def call(self, message):
            log.append((self.name, message.path, message.member, *message.body[2:]))
            return SimpleNamespace(
                message_type=ble_manager.MessageType.METHOD_RETURN,
                body=[SimpleNamespace(value=pairable)],
            )

        def disconnect(self):
            log.append((self.name, "closed"))

    async def pair(self):
        log.append("pair")
        if error:
            raise error

    monkeypatch.setattr(ble_manager, "MessageBus", Bus)
    monkeypatch.setattr(fake_bleak, "pair", pair)
    monkeypatch.setattr(fake_bleak, "_bus", Bus("bleak"), raising=False)
    monkeypatch.setattr(
        fake_bleak, "_device_path", "/org/bluez/hci1/dev_X", raising=False
    )
    await manager.connect_device(ADDRESS)
    pairing = manager.get_connection(ADDRESS).pair()
    if error:
        with pytest.raises(BleakError):
            await pairing
    else:
        await pairing

    def turn(on):
        variant = ble_manager.Variant("b", on)
        return [] if pairable else [("own", "/org/bluez/hci1", "Set", variant)]

    assert log == [
        ("bleak", "/org/bluez", "RegisterAgent"),
        ("own", "/org/bluez/hci1", "Get"),
        *turn(True),
        "pair",
        *turn(False),
        ("own", "closed"),
    ]


async def test_pairing_that_never_finishes_is_given_up(
    client, fake_bleak, monkeypatch
):
    async def hang(self):
        await asyncio.sleep(60)

    monkeypatch.setattr(fake_bleak, "pair", hang)
    monkeypatch.setattr(ble_manager, "PAIR_TIMEOUT", 0.05)
    await open_link(client)
    response = await client.bluetooth_device_pair(ADDRESS, timeout=5)
    assert not response.paired


async def test_unpair_answers_before_reporting_the_disconnect(
    client, manager, fake_bleak
):
    states = await open_link(client)
    await client.bluetooth_device_pair(ADDRESS)
    response = await client.bluetooth_device_unpair(ADDRESS)
    assert (response.success, response.error) == (True, 0)
    assert not fake_bleak.instances[-1].paired
    await asyncio.sleep(0.05)
    assert states == [True, False]
    assert manager.free_connections == 3


async def test_pair_and_unpair_need_a_connection(client):
    pairing = await client.bluetooth_device_pair(ADDRESS)
    unpairing = await client.bluetooth_device_unpair(ADDRESS)
    assert (pairing.paired, pairing.error) == (False, GATT_NOT_CONNECTED)
    assert (unpairing.success, unpairing.error) == (False, GATT_NOT_CONNECTED)

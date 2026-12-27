"""Which error code a failed GATT operation reports.

Home Assistant's client treats -1 as "the device disconnected" and drops the
connection, so only a link that is really gone may be reported that way.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from bleak.exc import BleakError

from bt_proxy import proto
from bt_proxy.api_server import APIConnection

pytestmark = pytest.mark.asyncio

ADDRESS = 0xC0D63C489B11
REQUEST = (
    proto.encode_field_uint64(1, ADDRESS)
    + proto.encode_field_varint(2, 7)
    + proto.encode_field_varint(3, 1)
)
HANDLERS = [
    ("_handle_gatt_get_services", "get_services"),
    ("_handle_gatt_read", "read_characteristic"),
    ("_handle_gatt_write", "write_characteristic"),
    ("_handle_gatt_read_descriptor", "read_descriptor"),
    ("_handle_gatt_write_descriptor", "write_descriptor"),
    ("_handle_gatt_notify", "start_notify"),
]


class AttError(BleakError):
    """Shaped like bleak 3's BleakGATTProtocolError, which older bleaks lack."""

    code = 5


async def error_sent(handler, operation, error, link_survives):
    """Run one failing GATT request and return the error code the client is sent."""
    conn = SimpleNamespace(connected=True)

    async def fail(*args):
        conn.connected = link_survives
        raise error

    setattr(conn, operation, fail)
    api = object.__new__(APIConnection)
    api.server = SimpleNamespace(
        ble_manager=SimpleNamespace(get_connection=lambda address: conn)
    )
    sent = []
    api._send_message = lambda msg_type, data: sent.append((msg_type, data))

    await getattr(api, handler)(REQUEST)

    [(msg_type, data)] = sent
    assert msg_type == proto.MSG_BLE_GATT_ERROR_RESPONSE
    code = proto.get_field_varint(proto.decode_fields(data), 3)
    return code - (1 << 64) if code >= 1 << 63 else code


@pytest.mark.parametrize("handler, operation", HANDLERS)
async def test_failure_on_a_live_link_is_not_a_disconnect(handler, operation):
    assert await error_sent(handler, operation, BleakError("no"), True) == 0x85
    assert await error_sent(handler, operation, AttError("no"), True) == 5


@pytest.mark.parametrize("handler, operation", HANDLERS)
async def test_losing_the_link_is_reported_as_a_disconnect(handler, operation):
    """Even when the device's last word was an ATT error."""
    assert await error_sent(handler, operation, BleakError("no"), False) == -1
    assert await error_sent(handler, operation, AttError("no"), False) == -1

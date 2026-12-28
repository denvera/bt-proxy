"""Learning the MTU without upsetting devices that want to be paired first."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

ADDRESS = 0xC0D63C489B11


@pytest.mark.asyncio
@pytest.mark.parametrize("as_tuple", [True, False], ids=["bleak 3", "older bleak"])
@pytest.mark.parametrize(
    "properties, bluez, mtu, asked",
    [
        (["notify"], {"MTU": 185}, 185, False),
        (["notify"], {}, 23, False),  # BlueZ before 5.62 doesn't say
        (["notify", "write-without-response"], {"MTU": 185}, 100, True),
    ],
)
async def test_connecting_does_not_subscribe_to_learn_the_mtu(
    manager, fake_bleak, monkeypatch, properties, bluez, mtu, asked, as_tuple
):
    """A device that wants pairing first may hang up on a subscription."""
    calls = []

    async def acquire_mtu(self):
        calls.append(self)
        self._mtu_size = 100

    char = SimpleNamespace(
        properties=properties, obj=("/path", bluez) if as_tuple else bluez
    )
    services = SimpleNamespace(characteristics={1: char})
    monkeypatch.setattr(fake_bleak, "services", services, raising=False)
    monkeypatch.setattr(fake_bleak, "_acquire_mtu", acquire_mtu, raising=False)

    assert await manager.connect_device(ADDRESS) == (True, mtu, 0)
    assert bool(calls) is asked

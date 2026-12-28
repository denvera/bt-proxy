"""BlueZ saying a device's services are resolved before it has added them."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bt_proxy import ble_manager

ADDRESS = 0xC0D63C489B11


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arriving, looks",
    [
        ([3], 1),  # there from the start
        ([0, 0, 2, 3, 3], 5),  # late, and not all at once
        ([0], 11),  # none at all: connect anyway
    ],
)
async def test_services_that_arrive_late_are_found(
    manager, fake_bleak, monkeypatch, arriving, looks
):
    class Backend:
        looked = 0
        services = None

        async def _get_services(self):
            if self.services is None:
                count = arriving[min(self.looked, len(arriving) - 1)]
                chars = {n: SimpleNamespace(properties=[], obj={}) for n in range(count)}
                self.services = SimpleNamespace(characteristics=chars)
                self.looked += 1
            return self.services

    backend = Backend()

    async def connect(self):
        await backend._get_services()
        self._connected = True

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(fake_bleak, "connect", connect)
    monkeypatch.setattr(fake_bleak, "_backend", backend, raising=False)
    monkeypatch.setattr(ble_manager.asyncio, "sleep", no_wait)

    assert (await manager.connect_device(ADDRESS))[0]
    assert backend.looked == looks
    assert len(backend.services.characteristics) == arriving[-1]

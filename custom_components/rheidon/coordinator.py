"""DataUpdateCoordinator polling the Rheidon device detail endpoint."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.config_entries import ConfigEntry
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import RheidonAuthError, RheidonClient, RheidonInvalidCredentialsError
from .const import CONF_BIND_ID, CONF_DEVICE_MODEL, CONF_DEVICE_NAME, CONF_DEV_ID, CONF_DEVICE_NO, CONF_PASSWORD, CONF_USERNAME, DEFAULT_POLL_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)


class RheidonCoordinator(DataUpdateCoordinator):
    """Fetch device state from the Rheidon cloud and cache it for entities."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        session: Any,
    ) -> None:
        self.entry = entry
        self.device_no: str = str(entry.data[CONF_DEVICE_NO])
        self.dev_id: str | None = _as_str_or_none(entry.data.get(CONF_DEV_ID))
        self.bind_id: str | None = _as_str_or_none(entry.data.get(CONF_BIND_ID))
        self.device_name: str = str(entry.data.get(CONF_DEVICE_NAME) or self.device_no)
        self.device_model: str | None = _as_str_or_none(entry.data.get(CONF_DEVICE_MODEL))

        self.api = RheidonClient(
            session,
            username=entry.data.get(CONF_USERNAME),
            password=entry.data.get(CONF_PASSWORD),
        )

        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{self.device_no}",
            update_interval=timedelta(seconds=DEFAULT_POLL_INTERVAL),
        )

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            try:
                return await self._fetch()
            except RheidonAuthError:
                # Token expired: force a fresh login and retry once.
                self.api.token = None
                return await self._fetch()
        except RheidonInvalidCredentialsError as exc:
            # Rejected credentials (e.g. password changed): ask the user to
            # re-authenticate instead of retrying the same password forever.
            raise ConfigEntryAuthFailed(str(exc)) from exc
        except RheidonAuthError as exc:
            # The token was still rejected right after a fresh login.
            raise ConfigEntryAuthFailed(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise UpdateFailed(f"error updating {self.device_no}: {exc}") from exc

    async def _fetch(self) -> dict[str, Any]:
        await self.api.ensure_authenticated()
        return await self.api.device_detail(
            device_no=self.device_no,
            bind_id=self.bind_id,
            dev_id=self.dev_id,
        )

    def device_identifiers(self) -> set[tuple[str, str]]:
        return {(DOMAIN, self.device_no)}

    def require_dev_id(self) -> str:
        """Return the devId used for control commands, or raise a clear error."""
        if not self.dev_id:
            raise HomeAssistantError("Device id (devId) is missing from the Rheidon device record")
        return self.dev_id


def _as_str_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)

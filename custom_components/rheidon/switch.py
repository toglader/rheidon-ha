"""Switch platform for the Rheidon EV charger (plug-now)."""

from __future__ import annotations

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .api import RheidonApiError
from .const import DOMAIN
from .coordinator import RheidonCoordinator
from .entity import RheidonEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: RheidonCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([RheidonPlugNowSwitch(coordinator)])


class RheidonPlugNowSwitch(RheidonEntity, SwitchEntity):
    """Plug-now / plug-and-charge toggle."""

    _attr_translation_key = "plug_now"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_plug_now"

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("plugNow"))

    async def async_turn_on(self, **kwargs) -> None:
        await self._set_plug_now(True)

    async def async_turn_off(self, **kwargs) -> None:
        await self._set_plug_now(False)

    async def _set_plug_now(self, enabled: bool) -> None:
        try:
            await self.coordinator.api.set_plug_now(self.coordinator.require_dev_id(), enabled)
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to toggle plug-now: {exc}") from exc
        await self.coordinator.async_request_refresh()

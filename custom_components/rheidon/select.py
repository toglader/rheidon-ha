"""Select platform for the Rheidon EV charger charge mode."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .api import RheidonApiError
from .const import CHARGE_MODES, DOMAIN
from .coordinator import RheidonCoordinator
from .entity import RheidonEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: RheidonCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([RheidonChargeModeSelect(coordinator)])


class RheidonChargeModeSelect(RheidonEntity, SelectEntity):
    """Charge mode (ECO / MAX / Manual / Plug Now)."""

    _attr_translation_key = "charge_mode"
    _attr_options = list(CHARGE_MODES)

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_charge_mode"

    @property
    def current_option(self) -> str | None:
        mode = self.data.get("modeType")
        return mode if mode in self._attr_options else None

    async def async_select_option(self, option: str) -> None:
        try:
            await self.coordinator.api.set_charge_mode(self.coordinator.require_dev_id(), option)
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to set charge mode: {exc}") from exc
        await self.coordinator.async_request_refresh()

"""Button platform for the Rheidon EV charger (start/stop)."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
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
    async_add_entities(
        [
            RheidonStartButton(coordinator),
            RheidonStopButton(coordinator),
        ]
    )


class RheidonStartButton(RheidonEntity, ButtonEntity):
    """Start charging."""

    _attr_translation_key = "start_charging"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_start_charging"

    async def async_press(self) -> None:
        try:
            await self.coordinator.api.start_charging(self.coordinator.require_dev_id())
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to start charging: {exc}") from exc
        await self.coordinator.async_request_refresh()


class RheidonStopButton(RheidonEntity, ButtonEntity):
    """Stop charging."""

    _attr_translation_key = "stop_charging"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_stop_charging"

    async def async_press(self) -> None:
        try:
            await self.coordinator.api.stop_charging(self.coordinator.require_dev_id())
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to stop charging: {exc}") from exc
        await self.coordinator.async_request_refresh()

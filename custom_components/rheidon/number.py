"""Number platform for the Rheidon EV charger (charge current + delay)."""

from __future__ import annotations

from homeassistant.components.number import NumberDeviceClass, NumberEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import UnitOfElectricCurrent, UnitOfTime
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import (
    CURRENT_MAX_DEFAULT,
    CURRENT_MIN,
    DELAY_MAX,
    DELAY_MIN,
    DOMAIN,
)
from .api import RheidonApiError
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
            RheidonChargeCurrentNumber(coordinator),
            RheidonChargeDelayNumber(coordinator),
        ]
    )


class RheidonChargeCurrentNumber(RheidonEntity, NumberEntity):
    """Charge current limit (6–16 A on the 11K)."""

    _attr_translation_key = "charge_current"
    _attr_device_class = NumberDeviceClass.CURRENT
    _attr_native_unit_of_measurement = UnitOfElectricCurrent.AMPERE
    _attr_native_step = 1

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_charge_current"

    @property
    def native_min_value(self) -> float:
        return float(CURRENT_MIN)

    @property
    def native_max_value(self) -> float:
        raw = self.data.get("maxCurrent")
        try:
            return float(int(raw))
        except (TypeError, ValueError):
            return float(CURRENT_MAX_DEFAULT)

    @property
    def native_value(self) -> float | None:
        raw = self.data.get("chargeCurrent")
        if raw in (None, ""):
            return None
        try:
            return float(raw)
        except (TypeError, ValueError):
            return None

    async def async_set_native_value(self, value: float) -> None:
        try:
            await self.coordinator.api.set_charge_current(self.coordinator.require_dev_id(), int(value))
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to set charge current: {exc}") from exc
        await self.coordinator.async_request_refresh()


class RheidonChargeDelayNumber(RheidonEntity, NumberEntity):
    """Delayed-charge time in minutes (0 disables it)."""

    _attr_translation_key = "charge_delay_minutes"
    _attr_native_unit_of_measurement = UnitOfTime.MINUTES
    _attr_native_step = 1
    _attr_native_min_value = float(DELAY_MIN)
    _attr_native_max_value = float(DELAY_MAX)

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_charge_delay_minutes"

    @property
    def native_value(self) -> float | None:
        raw = self.data.get("chargingYcModeTime")
        if raw in (None, ""):
            return None
        try:
            return float(raw)
        except (TypeError, ValueError):
            return None

    async def async_set_native_value(self, value: float) -> None:
        try:
            await self.coordinator.api.set_charge_delay(self.coordinator.require_dev_id(), int(value))
        except RheidonApiError as exc:
            raise HomeAssistantError(f"Failed to set charge delay: {exc}") from exc
        await self.coordinator.async_request_refresh()

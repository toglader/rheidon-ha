"""Binary sensor platform for the Rheidon EV charger."""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.core import HomeAssistant
from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers.entity_platform import AddEntitiesCallback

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
            RheidonOnlineBinarySensor(coordinator),
            RheidonChargingBinarySensor(coordinator),
            RheidonFaultBinarySensor(coordinator),
            RheidonPvEnabledBinarySensor(coordinator),
            RheidonAc500PairBinarySensor(coordinator),
            RheidonNetSwitchBinarySensor(coordinator),
        ]
    )


class RheidonOnlineBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether the charger is currently online."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_translation_key = "online"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_online"

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("online"))


class RheidonChargingBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether the charger is actively charging (status == 2)."""

    _attr_device_class = BinarySensorDeviceClass.BATTERY_CHARGING
    _attr_translation_key = "charging"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_charging"

    @property
    def is_on(self) -> bool:
        return self.data.get("status") == 2


class RheidonFaultBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether the charger reports an error/fault."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_translation_key = "fault"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_fault"

    @property
    def is_on(self) -> bool:
        data = self.data
        return bool(data.get("errCode") or data.get("faultType"))


class RheidonPvEnabledBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether PV (solar) charging is enabled."""

    _attr_translation_key = "pv_enabled"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_pv_enabled"

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("pvEnabled"))


class RheidonAc500PairBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether an AC500 device is paired to the charger."""

    _attr_translation_key = "ac500_pair"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_ac500_pair"

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("ac500Pair"))


class RheidonNetSwitchBinarySensor(RheidonEntity, BinarySensorEntity):
    """Whether the charger's network switch is enabled."""

    _attr_translation_key = "net_switch"

    def __init__(self, coordinator: RheidonCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.device_no}_net_switch"

    @property
    def is_on(self) -> bool:
        return bool(self.data.get("netSwitch"))

"""Sensor platform for the Rheidon EV charger."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfEnergy,
    UnitOfPower,
)
from homeassistant.helpers.entity import EntityCategory

from .const import DOMAIN
from .coordinator import RheidonCoordinator
from .entity import RheidonEntity

_NUMERIC_DEVICE_CLASSES = {
    SensorDeviceClass.POWER,
    SensorDeviceClass.ENERGY,
    SensorDeviceClass.VOLTAGE,
    SensorDeviceClass.CURRENT,
    SensorDeviceClass.TEMPERATURE,
}


@dataclass(frozen=True)
class RheidonSensorDescription(SensorEntityDescription):
    """Sensor description with the source field name in the device detail record."""

    field: str | None = None
    value_fn: Callable[[dict[str, Any]], Any] | None = None


def _sum_power(data: dict[str, Any]) -> float | None:
    """Total charging power = L1 + L2 + L3 (the API has no single total field)."""
    try:
        return sum(float(data[k]) for k in ("power", "powerP2", "powerP3"))
    except (TypeError, ValueError, KeyError):
        return None


SENSOR_TYPES: tuple[RheidonSensorDescription, ...] = (
    RheidonSensorDescription(
        key="power",
        translation_key="power",
        field="power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.KILO_WATT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="power_total",
        translation_key="power_total",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.KILO_WATT,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=_sum_power,
    ),
    RheidonSensorDescription(
        key="power_p2",
        translation_key="power_p2",
        field="powerP2",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.KILO_WATT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="power_p3",
        translation_key="power_p3",
        field="powerP3",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.KILO_WATT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="voltage",
        translation_key="voltage",
        field="voltage",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="voltage_p2",
        translation_key="voltage_p2",
        field="voltageP2",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="voltage_p3",
        translation_key="voltage_p3",
        field="voltageP3",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="energy",
        translation_key="energy",
        field="electricQuantity",
        device_class=SensorDeviceClass.ENERGY,
        native_unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
        state_class=SensorStateClass.TOTAL_INCREASING,
    ),
    RheidonSensorDescription(
        key="progress",
        translation_key="progress",
        field="progress",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="status",
        translation_key="status",
        field="status",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="charging_state",
        translation_key="charging_state",
        field="chargingState",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="max_current",
        translation_key="max_current",
        field="maxCurrent",
        device_class=SensorDeviceClass.CURRENT,
        native_unit_of_measurement=UnitOfElectricCurrent.AMPERE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="firmware",
        translation_key="firmware",
        field="devVersion",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="ip_address",
        translation_key="ip_address",
        field="ipaddress",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="last_report_time",
        translation_key="last_report_time",
        field="lastReportTime",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="temperature_status",
        translation_key="temperature_status",
        field="temperatureStatus",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="pv_mode",
        translation_key="pv_mode",
        field="pvMode",
    ),
    RheidonSensorDescription(
        key="phase",
        translation_key="phase",
        field="phase",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="home_total_current",
        translation_key="home_total_current",
        field="homeTotalCurrent",
        device_class=SensorDeviceClass.CURRENT,
        native_unit_of_measurement=UnitOfElectricCurrent.AMPERE,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    RheidonSensorDescription(
        key="ac500_current_power",
        translation_key="ac500_current_power",
        field="ac500CurrentPower",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.KILO_WATT,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="ac500_charged_energy",
        translation_key="ac500_charged_energy",
        field="ac500ChargedEnergy",
        device_class=SensorDeviceClass.ENERGY,
        native_unit_of_measurement=UnitOfEnergy.KILO_WATT_HOUR,
        state_class=SensorStateClass.TOTAL_INCREASING,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="charge_start_time",
        translation_key="charge_start_time",
        field="chargeStartTime",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="charge_end_time",
        translation_key="charge_end_time",
        field="chargeEndTime",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="time_zone",
        translation_key="time_zone",
        field="timeZone",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    RheidonSensorDescription(
        key="netmask",
        translation_key="netmask",
        field="netmask",
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
)


async def async_setup_entry(hass, entry, async_add_entities) -> None:
    coordinator: RheidonCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(RheidonSensor(coordinator, desc) for desc in SENSOR_TYPES)


class RheidonSensor(RheidonEntity, SensorEntity):
    """A sensor reading one field of the device detail record."""

    entity_description: RheidonSensorDescription

    def __init__(self, coordinator: RheidonCoordinator, description: RheidonSensorDescription) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{coordinator.device_no}_{description.key}"

    @property
    def native_value(self) -> Any:
        if self.entity_description.value_fn is not None:
            value = self.entity_description.value_fn(self.data)
        else:
            field = self.entity_description.field or self.entity_description.key
            value = self.data.get(field)
        if value is None:
            return None
        if self.entity_description.device_class in _NUMERIC_DEVICE_CLASSES:
            try:
                return float(value)
            except (TypeError, ValueError):
                return None
        if isinstance(value, (int, float)):
            return value
        return value

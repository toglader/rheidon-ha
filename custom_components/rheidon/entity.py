"""Shared base entity for the Rheidon integration."""

from __future__ import annotations

from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import RheidonCoordinator


class RheidonEntity(CoordinatorEntity):
    """Base class: ties entities to the coordinator and device info."""

    _attr_has_entity_name = True

    @property
    def data(self) -> dict:
        """Latest device detail, or an empty dict before the first update."""
        return self.coordinator.data or {}

    @property
    def device_info(self):
        data = self.data
        return {
            "identifiers": self.coordinator.device_identifiers(),
            "name": self.coordinator.device_name,
            "manufacturer": "Rheidon",
            "model": self.coordinator.device_model or "WB500",
            "sw_version": data.get("devVersion"),
        }

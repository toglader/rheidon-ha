"""Config flow for the Rheidon EV charger integration."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResult
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import RheidonApiError, RheidonAuthError, RheidonClient, RheidonInvalidCredentialsError
from .const import (
    CONF_BIND_ID,
    CONF_DEVICE_MODEL,
    CONF_DEVICE_NAME,
    CONF_DEVICE_NO,
    CONF_DEV_ID,
    CONF_PASSWORD,
    CONF_USERNAME,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


class RheidonConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Rheidon."""

    VERSION = 1

    def __init__(self) -> None:
        self._credentials: dict[str, Any] | None = None
        self._devices: list[dict[str, Any]] = []

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            username = (user_input.get(CONF_USERNAME) or "").strip()
            password = user_input.get(CONF_PASSWORD) or ""
            if not username or not password:
                errors["base"] = "missing_credentials"
            else:
                client = RheidonClient(
                    async_get_clientsession(self.hass),
                    username=username,
                    password=password,
                )
                try:
                    await client.login()
                    devices = await client.list_devices()
                except (RheidonInvalidCredentialsError, RheidonAuthError):
                    _LOGGER.warning("Rheidon login rejected (invalid credentials)")
                    errors["base"] = "invalid_auth"
                except RheidonApiError as exc:
                    _LOGGER.warning("Rheidon login/device-list failed: %s", exc)
                    errors["base"] = "cannot_connect"
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.exception("Unexpected error during Rheidon setup")
                    errors["base"] = "unknown"
                else:
                    devices = [d for d in devices if d.get("deviceNo")]
                    if not devices:
                        errors["base"] = "no_devices"
                    else:
                        self._credentials = {CONF_USERNAME: username, CONF_PASSWORD: password}
                        self._devices = devices
                        return await self.async_step_device()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USERNAME): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.EMAIL)
                    ),
                    vol.Required(CONF_PASSWORD): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_reauth(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Re-authenticate after the Rheidon cloud rejects the stored password.

        The first invocation receives the stored entry data, so delegate to a
        confirm step that actually collects the new credentials.
        """
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Collect and verify new credentials, then update the existing entry."""
        entry = self.hass.config_entries.async_get_entry(
            self.context.get("entry_id")
        )
        errors: dict[str, str] = {}
        current_username = ""
        if entry is not None:
            current_username = str(entry.data.get(CONF_USERNAME) or "")

        if user_input is not None:
            username = (user_input.get(CONF_USERNAME) or "").strip()
            password = user_input.get(CONF_PASSWORD) or ""
            if not username or not password:
                errors["base"] = "missing_credentials"
            else:
                client = RheidonClient(
                    async_get_clientsession(self.hass),
                    username=username,
                    password=password,
                )
                try:
                    await client.login()
                except (RheidonInvalidCredentialsError, RheidonAuthError):
                    _LOGGER.warning("Rheidon reauth login rejected (invalid credentials)")
                    errors["base"] = "invalid_auth"
                except RheidonApiError as exc:
                    _LOGGER.warning("Rheidon reauth login failed: %s", exc)
                    errors["base"] = "cannot_connect"
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.exception("Unexpected error during Rheidon reauth")
                    errors["base"] = "unknown"
                else:
                    if entry is not None:
                        new_data = {
                            **entry.data,
                            CONF_USERNAME: username,
                            CONF_PASSWORD: password,
                        }
                        self.hass.config_entries.async_update_entry(entry, data=new_data)
                        await self.hass.config_entries.async_reload(entry.entry_id)
                    return self.async_abort(reason="reauth_successful")

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USERNAME, default=current_username): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.EMAIL)
                    ),
                    vol.Required(CONF_PASSWORD): selector.TextSelector(
                        selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_device(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        errors: dict[str, str] = {}
        options = [
            selector.SelectOptionDict(
                value=str(dev.get("deviceNo")),
                label=_device_label(dev),
            )
            for dev in self._devices
        ]

        if user_input is not None:
            device_no = str(user_input.get(CONF_DEVICE_NO))
            device = next(
                (d for d in self._devices if str(d.get("deviceNo")) == device_no),
                None,
            )
            if device is None:
                errors["base"] = "no_devices"
            else:
                await self.async_set_unique_id(device_no)
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=_device_label(device),
                    data={
                        **self._credentials,
                        CONF_DEVICE_NO: str(device.get("deviceNo")),
                        CONF_DEV_ID: _as_str(device.get("devId")),
                        CONF_BIND_ID: _as_str(device.get("id")),
                        CONF_DEVICE_NAME: _as_str(device.get("devName")) or str(device.get("deviceNo")),
                        CONF_DEVICE_MODEL: _as_str(device.get("deviceModel")),
                    },
                )

        return self.async_show_form(
            step_id="device",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_DEVICE_NO): selector.SelectSelector(
                        selector.SelectSelectorConfig(options=options)
                    )
                }
            ),
            errors=errors,
        )


def _as_str(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)


def _device_label(dev: dict[str, Any]) -> str:
    name = dev.get("devName") or dev.get("deviceNo")
    model = dev.get("deviceModel")
    return f"{name} ({model})" if model else str(name)

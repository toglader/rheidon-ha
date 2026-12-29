"""Async HTTP client for the Rheidon cloud API.

Only the standard HA `aiohttp` runtime is used; the envelope handling mirrors the
official app (success when `code` is "200"/"20001" or `success` is true, payload in
`data`, HTTP 401 means the bearer token is no longer valid).
"""

from __future__ import annotations

import logging
from typing import Any

import aiohttp

from .const import API_BASE_URL, DEFAULT_TIMEOUT

_LOGGER = logging.getLogger(__name__)

_OK_CODES = {"200", "20001"}

# Business error codes the official Rheidon+ app classifies as "登录失效"
# (login invalid) and logs the user out on. A login rejected with one of these
# means the stored credentials are no longer accepted, so Home Assistant should
# ask the user to re-authenticate. Any other business error code is treated as
# a transient/connection failure (retried) rather than forcing a reauth prompt.
_AUTH_REJECT_CODES = frozenset({"A00004", "A00006", "A00007", "U0230"})

PATH_LOGIN = "/app-api/user/login"
PATH_LIST2 = "/app-api/rt/rt-device-bind-user/list2"
PATH_LIST = "/app-api/rt/rt-device-bind-user/list"
PATH_DETAIL = "/app-api/rt/rt-device-bind-user/detail"
PATH_SET_CURRENT = "/app-api/rt/rt-device/set/charge/current"
PATH_SET_MODE = "/app-api/rt/rt-device/set/charge/modeType"
PATH_SET_DELAY = "/app-api/rt/rt-device/set/charge/delay"
PATH_SET_DELAY2 = "/app-api/rt/rt-device/set/charge/delay2"
PATH_START = "/app-api/rt/rt-device/start/charging"
PATH_STOP = "/app-api/rt/rt-device/end/charging"
PATH_PLUG_NOW = "/app-api/rt/rt-device/editPlugNow"


class RheidonApiError(Exception):
    """Base error for the Rheidon cloud API."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class RheidonAuthError(RheidonApiError):
    """The bearer token is missing or no longer valid (HTTP 401)."""


class RheidonInvalidCredentialsError(RheidonApiError):
    """Login was rejected: the username or password is not accepted."""


class RheidonClient:
    """Small async client for login, device read, and charge control."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        username: str | None = None,
        password: str | None = None,
        base_url: str = API_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self.username = username
        self.password = password
        self.token: str | None = None

    # ------------------------------------------------------------------ #
    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth: bool = True,
    ) -> Any:
        url = self._base_url + path
        headers = {
            "Accept": "application/json",
            "Accept-Language": "en",
            "User-Agent": "rheidon-homeassistant/1.0.0",
        }
        if json_body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        try:
            async with self._session.request(
                method,
                url,
                params=params,
                json=json_body,
                headers=headers,
                timeout=self._timeout,
            ) as resp:
                status = resp.status
                raw = await resp.text()
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise RheidonApiError(f"network error contacting {self._base_url}: {exc}") from exc

        if status == 401:
            raise RheidonAuthError(f"HTTP 401 from {path}")
        if status != 200:
            raise RheidonApiError(f"HTTP {status} from {path}")

        try:
            import json

            envelope = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise RheidonApiError(f"invalid JSON from {path}: {exc}") from exc

        if not isinstance(envelope, dict):
            envelope = {"code": "200", "data": envelope}

        code = envelope.get("code")
        ok = envelope.get("success") is True or str(code) in _OK_CODES
        if not ok:
            msg = envelope.get("msg") or envelope.get("message") or f"API error code {code}"
            suffix = f" [code {code}]" if code not in (None, "", "200") else ""
            raise RheidonApiError(
                f"{path}: {msg}{suffix}",
                code=str(code) if code not in (None, "", "200") else None,
            )

        return envelope.get("data")

    # ------------------------------------------------------------------ #
    async def login(self) -> dict[str, Any]:
        """Log in with username/password and keep the returned bearer token."""
        if not self.username or not self.password:
            raise RheidonInvalidCredentialsError("username and password are required to log in")
        try:
            data = await self._request(
                "POST",
                PATH_LOGIN,
                json_body={
                    "loginType": "PHONE_EMAIL",
                    "password": self.password,
                    "userName": self.username,
                },
                auth=False,
            )
        except RheidonAuthError as exc:
            raise RheidonInvalidCredentialsError(f"login rejected: {exc}") from exc
        except RheidonApiError as exc:
            # The login endpoint answers a wrong password with HTTP 200 and a
            # business error code rather than an HTTP 401. Only map the codes
            # the official app treats as "login invalid"; leave other codes
            # (e.g. a temporary server error) as connection errors so they are
            # retried instead of prompting the user to re-authenticate.
            if exc.code in _AUTH_REJECT_CODES:
                raise RheidonInvalidCredentialsError(f"login rejected: {exc}") from exc
            raise
        if not isinstance(data, dict):
            raise RheidonApiError("unexpected login response")
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise RheidonApiError("login succeeded but no token was returned")
        self.token = token
        return data

    async def ensure_authenticated(self) -> None:
        """Log in only when there is no token yet."""
        if self.token:
            return
        await self.login()

    async def list_devices(self) -> list[dict[str, Any]]:
        """Return the device list (tries list2 then the legacy list endpoint)."""
        last_error: Exception | None = None
        for path in (PATH_LIST2, PATH_LIST):
            try:
                data = await self._request("GET", path)
            except RheidonApiError as exc:  # noqa: PERF203
                last_error = exc
                continue
            devices = _normalize_device_list(data)
            if devices:
                return devices
        if last_error is not None:
            raise last_error
        return []

    async def device_detail(
        self,
        *,
        device_no: str | None = None,
        bind_id: str | None = None,
        dev_id: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if device_no:
            params["deviceNo"] = device_no
        elif bind_id:
            params["id"] = bind_id
        elif dev_id:
            params["devId"] = dev_id
        else:
            raise ValueError("one of device_no, bind_id or dev_id is required")
        data = await self._request("GET", PATH_DETAIL, params=params)
        return data if isinstance(data, dict) else {}

    # ---------------------------------------------------------------- #
    async def set_charge_current(self, dev_id: str, amps: int) -> Any:
        return await self._request(
            "POST", PATH_SET_CURRENT, json_body={"devId": dev_id, "chargeCurrent": int(amps)}
        )

    async def set_charge_mode(self, dev_id: str, mode_type: str) -> Any:
        return await self._request(
            "POST", PATH_SET_MODE, json_body={"devId": dev_id, "modeType": mode_type}
        )

    async def set_charge_delay(self, dev_id: str, minutes: int) -> Any:
        """Set the delayed-charge time in minutes (0 disables it)."""
        materialized = 0 if int(minutes) > 0 else 3
        body = {"devId": dev_id, "chargingMode": materialized, "chargingYcModeTime": int(minutes)}
        try:
            return await self._request("POST", PATH_SET_DELAY2, json_body=body)
        except RheidonApiError:
            # The app bundle ships both /delay and /delay2; fall back to /delay.
            return await self._request("POST", PATH_SET_DELAY, json_body=body)

    async def start_charging(self, dev_id: str) -> Any:
        return await self._request("POST", PATH_START, json_body={"devId": dev_id})

    async def stop_charging(self, dev_id: str) -> Any:
        return await self._request("POST", PATH_STOP, json_body={"devId": dev_id})

    async def set_plug_now(self, dev_id: str, enabled: bool) -> Any:
        return await self._request(
            "POST", PATH_PLUG_NOW, json_body={"devId": dev_id, "plugNow": 1 if enabled else 0}
        )


def _normalize_device_list(data: Any) -> list[dict[str, Any]]:
    """The device endpoints return a bare array, or occasionally a wrapper object."""
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        for key in ("records", "list", "rows", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return [d for d in value if isinstance(d, dict)]
    return []

"""Protocol codec for the Rheidon A002 BLE service (static-analysis derived).

Sources in app JS bundle 2.1.7 (`pages/deviceHome/productPro.vue`,
`common/ble/bleChargerBle.js`, module `3fd4`):
  * 8-bit additive checksum: sum(payload) & 0xFF appended as last byte
  * C306 control: start / stop charging
  * C307 config: current, mode, delay, time, firmware query, plug-now
  * C308 notifications: 0x81 telemetry, 0x92 OCPP report, 0x95 parameter report,
    0x94 config response, 0xE0 OTA status
  * C309 confirmation ACK: [0xFF, seq_lo, seq_hi, type, checksum]
  * FF00 provisioning / whitelist / PSK auth
"""

from __future__ import annotations

import json
import math
import time
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# GATT identifiers
# ---------------------------------------------------------------------------

SERVICE_A002 = "0000a002-0000-1000-8000-00805f9b34fb"
CHAR_C305_REALTIME = "0000c305-0000-1000-8000-00805f9b34fb"  # notify
CHAR_C306_CONTROL = "0000c306-0000-1000-8000-00805f9b34fb"  # write
CHAR_C307_CONFIG = "0000c307-0000-1000-8000-00805f9b34fb"  # write
CHAR_C308_STATUS = "0000c308-0000-1000-8000-00805f9b34fb"  # notify
CHAR_C309_CONFIRM = "0000c309-0000-1000-8000-00805f9b34fb"  # write
CHAR_E001_OTA_CTRL = "0000e001-0000-1000-8000-00805f9b34fb"
CHAR_E002_OTA_DATA = "0000e002-0000-1000-8000-00805f9b34fb"
CHAR_E003_OTA_STATUS = "0000e003-0000-1000-8000-00805f9b34fb"
SERVICE_E000 = "0000e000-0000-1000-8000-00805f9b34fb"

SERVICE_FF00 = "0000ff00-0000-1000-8000-00805f9b34fb"
CHAR_FF01_WRITE = "0000ff01-0000-1000-8000-00805f9b34fb"
CHAR_FF02_NOTIFY = "0000ff02-0000-1000-8000-00805f9b34fb"
CHAR_FF03_CTRL = "0000ff03-0000-1000-8000-00805f9b34fb"

BLE_PSK_KEY = "rheidontech"

ALLOWED_NAME_PREFIXES = ("WB500", "HC800", "HC820", "HC720", "AC550", "PC1", "PC2")

MODES = {0: "Plug Now", 1: "ECO", 2: "MAX", 3: "Manual"}
MODES_BY_NAME = {
    "plug_now": 0,
    "plugnow": 0,
    "0": 0,
    "eco": 1,
    "1": 1,
    "max": 2,
    "2": 2,
    "manual": 3,
    "3": 3,
}

OCPP_STATUS_NAMES = {
    0: "Available",
    1: "Preparing",
    2: "Charging",
    3: "SuspendedEVSE",
    4: "SuspendedEV",
    5: "Finishing",
    6: "Reserved",
    7: "Unavailable",
    8: "Faulted",
    9: "Stopped",
}

# app devInfo.status values: 1 standby, 2 charging, 3 not charging/abnormal,
# 4 fault, 5 stopped
OCPP_DEV_STATUS = {0: 1, 1: 3, 2: 2, 8: 4, 9: 5}

ERROR_NAMES = {
    0: "NoError",
    1501: "1501",
    1502: "1502",
    1103: "1103",
    1306: "1306",
    2807: "2807",
    2608: "2608",
    2409: "2409",
    2410: "2410",
    2011: "2011",
    2712: "2712",
    2913: "2913",
    2917: "2917",
}

CONFIG_ERROR_NAMES = {
    0: "none",
    1: "parameter_error",
    5: "unknown_command",
    6: "checksum_error",
}

OTA_STATUS_NAMES = {
    0: "idle",
    1: "receiving",
    2: "writing",
    3: "done",
    4: "failed",
}

OTA_ERROR_NAMES = {
    0: "none",
    1: "parameter_error",
    2: "checksum_error",
    3: "write_failed",
    4: "verify_failed",
    5: "aborted",
    6: "stm32_upgrade_failed",
    7: "block_sequence_error",
    8: "length_mismatch",
    9: "ota_in_progress",
    10: "insufficient_resources",
}


def norm_uuid(uuid: str) -> str:
    """Normalise a BLE UUID string (short 16-bit or 128-bit) to lowercase 128-bit."""
    u = str(uuid or "").strip().lower()
    if len(u) == 4:
        return f"0000{u}-0000-1000-8000-00805f9b34fb"
    if len(u) == 8:
        return f"{u}-0000-1000-8000-00805f9b34fb"
    return u


def is_allowed_name(name: str) -> bool:
    if not name:
        return False
    n = str(name).strip()
    if n.startswith("PC"):
        return n[:3] in ("PC1", "PC2")
    return n[:5] in ("WB500", "HC800", "HC820", "HC720", "AC550")


def split_ble_name(name: str) -> tuple[str, str]:
    """Return (model, device_no) per app convention: last 8 chars = deviceNo."""
    n = str(name or "").strip()
    if len(n) > 9:
        return n[: len(n) - 9], n[-8:]
    if len(n) > 8:
        return n[:-9], n[-8:]
    return n, ""


# ---------------------------------------------------------------------------
# Checksum helpers
# ---------------------------------------------------------------------------


def checksum(data: bytes | bytearray | list[int]) -> int:
    """8-bit additive checksum used by all A002 frames."""
    return sum(data) & 0xFF


def with_checksum(payload: bytes | bytearray | list[int]) -> bytes:
    p = bytes(payload)
    return p + bytes([checksum(p)])


def verify_checksum(frame: bytes) -> bool:
    return len(frame) >= 1 and checksum(frame[:-1]) == frame[-1]


# ---------------------------------------------------------------------------
# Command encoders (payload + checksum)
# ---------------------------------------------------------------------------


def _u8(value: int, name: str) -> int:
    v = int(value)
    if not 0 <= v <= 255:
        raise ValueError(f"{name} out of u8 range: {value}")
    return v


def cmd_change_current(amps: int) -> bytes:
    """C307: [0x01, amps, checksum]."""
    return with_checksum([0x01, _u8(amps, "amps")])


def cmd_set_charge_mode(mode: int | str) -> bytes:
    """C307: [0x02, mode, checksum]; 0 Plug Now, 1 ECO, 2 MAX, 3 Manual."""
    if isinstance(mode, str):
        key = mode.strip().lower().replace(" ", "_")
        if key not in MODES_BY_NAME:
            raise ValueError(f"unknown charge mode: {mode!r}")
        m = MODES_BY_NAME[key]
    else:
        m = int(mode)
    if m not in MODES:
        raise ValueError(f"charge mode must be 0..3, got {m}")
    return with_checksum([0x02, m])


def cmd_set_delay(hours: int, minutes: int, seconds: int) -> bytes:
    """C307: [0x03, h, m, s, checksum]."""
    h = min(max(int(hours), 0), 23)
    m = min(max(int(minutes), 0), 59)
    s = min(max(int(seconds), 0), 59)
    return with_checksum([0x03, h, m, s])


def cmd_query_firmware_version() -> bytes:
    """C307: [0x04, checksum] (checksum == 0x04)."""
    return with_checksum([0x04])


def local_epoch(now: float | None = None, utc_offset_seconds: int | None = None) -> int:
    """Compute the app's `unixSecondsLocal`: epoch seconds shifted to local wall time.

    The app uses `floor(Date.now()/1000) + local_utc_offset_seconds`, so the device
    receives a 'local epoch' (e.g. UTC+2 => now + 7200). Returns an unsigned u32.
    """
    if now is None:
        now = time.time()
    if utc_offset_seconds is None:
        offset = datetime.fromtimestamp(now).astimezone().utcoffset()
        utc_offset_seconds = int(offset.total_seconds()) if offset else 0
    return (int(math.floor(now)) + int(utc_offset_seconds)) & 0xFFFFFFFF


def cmd_sync_time(now: float | None = None, utc_offset_seconds: int | None = None) -> bytes:
    """C307: [0x05, localEpoch u32 LE, checksum]."""
    t = local_epoch(now, utc_offset_seconds)
    return with_checksum([0x05, t & 0xFF, (t >> 8) & 0xFF, (t >> 16) & 0xFF, (t >> 24) & 0xFF])


def cmd_set_plug_now(enable: bool) -> bytes:
    """C307: [0x06, 0|1, checksum] ('plug now' / 即插即充 enable)."""
    return with_checksum([0x06, 1 if enable else 0])


def cmd_start_charging(amps: int) -> bytes:
    """C306: [0x01, amps, 0, 0, checksum]."""
    return with_checksum([0x01, _u8(amps, "amps"), 0x00, 0x00])


def cmd_stop_charging() -> bytes:
    """C306: [0x02, checksum]."""
    return with_checksum([0x02])


def ack_report(seq: int, report_type: int) -> bytes:
    """C309 confirmation frame: [0xFF, seq_lo, seq_hi, type, checksum]."""
    s = int(seq) & 0xFFFF
    return with_checksum([0xFF, s & 0xFF, (s >> 8) & 0xFF, report_type & 0xFF])


# Whitelist / provisioning helpers (raw bytes, no checksum)


def whitelist_query() -> bytes:
    return b"WL\x03"


def whitelist_bind() -> bytes:
    return b"WL\x01"


def whitelist_unbind() -> bytes:
    return b"WL\x00"


def auth_payload() -> bytes:
    """FF01 PSK auth JSON payload (matches JSON.stringify in app)."""
    return json.dumps({"cmd": "auth", "key": BLE_PSK_KEY}, separators=(",", ":")).encode()


def ready_requires_psk(payload: dict[str, Any]) -> bool:
    """Mirror app's isNewPileFromReady(): auth == 'psk' or numeric proto >= 2."""
    if not isinstance(payload, dict):
        return False
    if payload.get("message") != "Ready":
        return False
    if payload.get("auth") == "psk":
        return True
    proto = payload.get("proto")
    return isinstance(proto, (int, float)) and not isinstance(proto, bool) and proto >= 2


# ---------------------------------------------------------------------------
# Frame parsers
# ---------------------------------------------------------------------------

TELEMETRY_CMD = 0x81
OCPP_STATUS_CMD = 0x92
CONFIG_RESPONSE_CMD = 0x94
PARAM_REPORT_CMD = 0x95
OTA_STATUS_CMD = 0xE0


def _u16(data: bytes, off: int) -> int:
    return data[off] | (data[off + 1] << 8)


def _u32(data: bytes, off: int) -> int:
    return (
        data[off]
        | (data[off + 1] << 8)
        | (data[off + 2] << 16)
        | (data[off + 3] << 24)
    )


def _round_half_up(value: float, digits: int) -> float:
    scale = 10**digits
    return math.floor(value * scale + 0.5) / scale


def parse_telemetry(frame: bytes) -> dict[str, Any]:
    """Decode a 0x81 realtime frame (12 / 22 / 32 bytes)."""
    if len(frame) < 12:
        raise ValueError(f"telemetry frame too short: {len(frame)} bytes")
    if frame[0] != TELEMETRY_CMD:
        raise ValueError(f"not a telemetry frame: 0x{frame[0]:02x}")
    phases: list[dict[str, float]] = []
    max_phases = 3 if len(frame) >= 32 else (2 if len(frame) >= 22 else 1)
    for idx in range(max_phases):
        base = 2 + idx * 10
        phases.append(
            {
                "voltage": _round_half_up(_u16(frame, base) / 10.0, 1),
                "current": _round_half_up(_u16(frame, base + 2) / 100.0, 2),
                "power": _round_half_up(_u16(frame, base + 4) / 1000.0, 3),
                "kwh": _round_half_up(_u32(frame, base + 6) / 1000.0, 3),
            }
        )
    out: dict[str, Any] = {
        "type": "telemetry",
        "length": len(frame),
        "phases": phases,
        "total_power": _round_half_up(sum(p["power"] for p in phases), 3),
        "total_current": _round_half_up(sum(p["current"] for p in phases), 2),
        "total_kwh": _round_half_up(sum(p["kwh"] for p in phases), 3),
    }
    # Phase-1 aliases matching the app's panelInfo keys, plus phase 2/3 keys.
    for key in ("voltage", "current", "power", "kwh"):
        out[key] = phases[0][key]
    for idx in (1, 2):
        if idx < len(phases):
            for key in ("voltage", "current", "power", "kwh"):
                out[f"{key}{idx + 1}"] = phases[idx][key]
    return out


def parse_status_report(frame: bytes) -> dict[str, Any]:
    """Decode 0x92 OCPP-like status report (8 bytes)."""
    if len(frame) < 8:
        raise ValueError(f"status report too short: {len(frame)} bytes")
    if frame[0] != OCPP_STATUS_CMD:
        raise ValueError(f"not a status report: 0x{frame[0]:02x}")
    seq = _u16(frame, 1)
    data_len = frame[3]
    status_code = frame[4]
    error_code = _u16(frame, 5)
    expected = checksum(frame[:7])
    return {
        "type": "status_report",
        "seq": seq,
        "data_len": data_len,
        "status_code": status_code,
        "status_name": OCPP_STATUS_NAMES.get(
            status_code, f"Unknown Status (0x{status_code:02X})"
        ),
        "dev_status": OCPP_DEV_STATUS.get(status_code, 3),
        "error_code": error_code,
        "error_name": ERROR_NAMES.get(error_code, f"Unknown Error (0x{error_code:04X})"),
        "checksum_ok": len(frame) == 8 and frame[7] == expected,
        "raw_length": len(frame),
    }


def _decode_param(param_id: int, data: bytes) -> dict[str, Any]:
    p: dict[str, Any] = {"param_id": param_id}
    if param_id == 1:
        p["kind"] = "charge_mode"
        if data:
            p["mode"] = data[0]
            p["mode_name"] = MODES.get(data[0], "Unknown")
    elif param_id == 2:
        p["kind"] = "charge_current"
        if len(data) >= 2:
            raw = _u16(data, 0)
            p["raw"] = raw
            p["amps"] = _round_half_up(raw * 0.01, 2)
    elif param_id == 3:
        p["kind"] = "screen_sensor"
        p["enabled"] = bool(data and data[0] == 1)
    elif param_id == 4:
        p["kind"] = "light_accessory"
        p["present"] = bool(data and data[0] == 1)
    elif param_id == 5:
        p["kind"] = "light_sensor"
        p["enabled"] = bool(data and data[0] == 1)
    elif param_id == 6:
        p["kind"] = "ac500_paired"
        p["paired"] = bool(data and data[0] == 1)
    elif param_id == 7:
        p["kind"] = "ac500_pv_enabled"
        p["enabled"] = bool(data and data[0] == 1)
    elif param_id == 8:
        p["kind"] = "card_list"
        if data:
            count = data[0]
            cards = []
            for i in range(count):
                off = 1 + 4 * i
                if off + 4 > len(data):
                    break
                cards.append(data[off : off + 4].hex().upper())
            p["count"] = count
            p["cards"] = cards
    elif param_id == 9:
        p["kind"] = "charging_records"
        records = []
        if data:
            count = data[0]
            rec_size = 13
            for i in range(count):
                off = 1 + i * rec_size
                if off + rec_size > len(data):
                    break
                index = data[off]
                start = _u32(data, off + 1)
                end = _u32(data, off + 5)
                energy_wh = _u32(data, off + 9)
                kwh = _round_half_up(energy_wh * 0.001, 2)
                if energy_wh > 0 and kwh == 0:
                    kwh = 0.01
                records.append(
                    {
                        "index": index,
                        "start_epoch": start,
                        "end_epoch": end,
                        "start_utc": _iso_utc(start),
                        "end_utc": _iso_utc(end),
                        "energy_wh": energy_wh,
                        "energy_kwh": kwh,
                    }
                )
            p["count"] = count
            p["records"] = records
    elif param_id == 10:
        p["kind"] = "cable_max_current"
        if len(data) >= 2:
            raw = _u16(data, 0)
            p["raw"] = raw
            p["amps"] = _round_half_up(raw * 0.01, 2)
    elif param_id == 11:
        p["kind"] = "home_max_current"
        if len(data) >= 2:
            raw = _u16(data, 0)
            p["raw"] = raw
            p["amps"] = _round_half_up(raw * 0.01, 2)
    elif param_id == 12:
        p["kind"] = "delay_charging"
        if len(data) >= 3:
            p["hours"], p["minutes"], p["seconds"] = data[0], data[1], data[2]
            p["text"] = f"{data[0]:02d}:{data[1]:02d}:{data[2]:02d}"
    elif param_id == 13:
        p["kind"] = "firmware_version"
        p["version"] = data.decode("utf-8", errors="replace").rstrip("\x00")
    elif param_id == 14:
        p["kind"] = "product_model"
        p["model"] = data.decode("utf-8", errors="replace").rstrip("\x00")
    elif param_id == 15:
        p["kind"] = "charging_duration"
        if len(data) >= 3:
            p["hours"], p["minutes"], p["seconds"] = data[0], data[1], data[2]
            p["text"] = f"{data[0]:02d}:{data[1]:02d}:{data[2]:02d}"
    elif param_id == 16:
        p["kind"] = "plug_now"
        p["enabled"] = bool(data and data[0] == 1)
    else:
        p["kind"] = "unknown"
    p["data_hex"] = data.hex().upper()
    return p


def _iso_utc(epoch: int) -> str:
    if not epoch:
        return ""
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def parse_parameter_report(frame: bytes) -> dict[str, Any]:
    """Decode 0x95 parameter report.

    Frame: 95 <seq_lo> <seq_hi> <len> <param_id> <data...> <checksum>
    where len = 1 + data length.
    """
    if len(frame) < 6:
        raise ValueError(f"parameter report too short: {len(frame)} bytes")
    if frame[0] != PARAM_REPORT_CMD:
        raise ValueError(f"not a parameter report: 0x{frame[0]:02x}")
    seq = _u16(frame, 1)
    declared_len = frame[3]
    param_id = frame[4]
    data_len = max(declared_len - 1, 0)
    data = frame[5 : 5 + data_len]
    expected = checksum(frame[:-1])
    out: dict[str, Any] = {
        "type": "parameter_report",
        "seq": seq,
        "declared_len": declared_len,
        "checksum_ok": frame[-1] == expected,
        "raw_length": len(frame),
    }
    out.update(_decode_param(param_id, data))
    return out


def parse_config_response(frame: bytes) -> dict[str, Any]:
    """Decode 0x94 config command response (7 bytes)."""
    if len(frame) < 7:
        raise ValueError(f"config response too short: {len(frame)} bytes")
    if frame[0] != CONFIG_RESPONSE_CMD:
        raise ValueError(f"not a config response: 0x{frame[0]:02x}")
    expected = checksum(frame[:6])
    status = frame[4]
    error = frame[5]
    return {
        "type": "config_response",
        "data_len": frame[1],
        "char_id": frame[2],
        "cmd": frame[3],
        "status": status,
        "success": status == 0,
        "error": error,
        "error_name": CONFIG_ERROR_NAMES.get(error, f"unknown_0x{error:02X}"),
        "checksum_ok": frame[6] == expected,
        "raw_length": len(frame),
    }


def parse_ota_status(frame: bytes) -> dict[str, Any]:
    """Decode 0xE0 OTA status frame (8 bytes)."""
    if len(frame) < 8:
        raise ValueError(f"OTA status too short: {len(frame)} bytes")
    if frame[0] != OTA_STATUS_CMD:
        raise ValueError(f"not an OTA status frame: 0x{frame[0]:02x}")
    expected = checksum(frame[:7])
    status = frame[4]
    error = frame[6]
    return {
        "type": "ota_status",
        "seq": _u16(frame, 1),
        "status": status,
        "status_name": OTA_STATUS_NAMES.get(status, f"unknown_0x{status:02X}"),
        "progress": frame[5],
        "error": error,
        "error_name": OTA_ERROR_NAMES.get(error, f"unknown_0x{error:02X}"),
        "checksum_ok": frame[7] == expected,
        "raw_length": len(frame),
    }


def parse_frame(frame: bytes) -> dict[str, Any]:
    """Dispatch an A002 notification frame by its command byte."""
    if not frame:
        return {"type": "empty"}
    cmd = frame[0]
    try:
        if cmd == TELEMETRY_CMD:
            return parse_telemetry(frame)
        if cmd == OCPP_STATUS_CMD:
            return parse_status_report(frame)
        if cmd == PARAM_REPORT_CMD:
            return parse_parameter_report(frame)
        if cmd == CONFIG_RESPONSE_CMD:
            return parse_config_response(frame)
        if cmd == OTA_STATUS_CMD:
            return parse_ota_status(frame)
    except ValueError as exc:
        return {"type": "error", "cmd": cmd, "error": str(exc)}
    return {"type": "raw", "cmd": cmd}


def decode_json_notification(data: bytes) -> dict[str, Any] | None:
    """Decode a UTF-8 JSON notification from FF02; return None if not JSON."""
    try:
        text = data.decode("utf-8", errors="strict").strip("\x00 \t\r\n")
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None

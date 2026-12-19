"""Evidence redaction and packaging helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any

MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
BLE_NAME_RE = re.compile(
    r"\b((?:WB500|HC800|HC820|HC720|AC550|PC[12][0-9A-Z]{0,6})(?:-[A-Za-z0-9+]+)*)-([0-9A-Za-z]{8})\b"
)
BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?[A-Za-z0-9._~+/=-]+")
SENSITIVE_KEYS = {
    "ssid",
    "password",
    "passwd",
    "pwd",
    "token",
    "user_token",
    "usertoken",
    "access_token",
    "refresh_token",
    "authorization",
    "device_no",
    "deviceno",
    "devid",
    "dev_id",
    "deviceid",
    "device_id",
    "userid",
    "user_id",
    "username",
    "email",
    "account",
    "mobile",
    "phone",
    "nickname",
    "bleid",
    "ble_id",
    "serial",
    "serialnumber",
    "serial_number",
    "chargepointserialnumber",
    "iccid",
    "imsi",
    "idtag",
    "id_tag",
    "cp_id",
    "charge_point_id",
    "useraccount",
    "user_account",
    "loginpassword",
    "login_password",
    "devcode",
    "dev_code",
    "key",
    # cloud device-detail labels carry the deviceNo/device id as their value
    "label",
}
_SECRET_KEY_ALT = "|".join(
    re.escape(k) for k in sorted(SENSITIVE_KEYS, key=len, reverse=True)
)
KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(\"?'?(?:" + _SECRET_KEY_ALT + r")'?\"?\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;&}\]]+)"
)
PRIVATE_IP_RE = re.compile(
    r"\b((?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d+){1,2})\.\d+\b"
)
OCPP_PATH_RE = re.compile(r"(?i)(/ocpp/)([^/?#\s\"']+)")
OCPP_CP_MD_RE = re.compile(r"(cp=`)([^`]*)`")
MQTT_TOPIC_ID_RE = re.compile(r"(/dev/[A-Za-z0-9_]+/)([^/\s\"']+)")
MQTT_USER_TOPIC_ID_RE = re.compile(r"(/user/)(\d+)(?=/)")
CONFIG_VALUE_TEXT_RE = re.compile(
    r'(?i)("key"\s*:\s*"[^"]*"\s*,[^{}\[\]]*?"value"\s*:\s*)'
    r'("[^"]*"|\'[^\']*\'|[^,}\]]+)'
)
SENSITIVE_CONFIG_TERMS = (
    "serial",
    "password",
    "passwd",
    "token",
    "secret",
    "key",
    "idtag",
    "id_tag",
    "ssid",
    "iccid",
    "imsi",
    "device",
    "devcode",
    "useraccount",
    "login",
)


def _sensitive_config_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(term.replace("_", "") in normalized for term in SENSITIVE_CONFIG_TERMS)


def _redact_config_key_list(items: list[Any], redact_ips: bool) -> list[Any]:
    """Mask values of sensitive OCPP configuration keys while keeping key names."""
    out: list[Any] = []
    for item in items:
        if not isinstance(item, dict):
            out.append(redact_obj(item, redact_ips))
            continue
        cfg_name = item.get("key")
        redacted: dict[str, Any] = {}
        for k, v in item.items():
            kl = str(k).lower()
            if kl == "key" and isinstance(v, str):
                # Configuration key names (ChargePointSerialNumber etc.) are useful
                # evidence and not secret by themselves.
                redacted[k] = redact_text(v, redact_ips)
            elif kl == "value" and _sensitive_config_name(cfg_name):
                redacted[k] = "<REDACTED>"
            else:
                redacted[k] = redact_obj(v, redact_ips)
        out.append(redacted)
    return out


def redact_text(text: str, redact_ips: bool = False) -> str:
    text = MAC_RE.sub("XX:XX:XX:XX:XX:XX", text)
    text = BLE_NAME_RE.sub(r"\1-<DEVICE_NO>", text)
    text = BEARER_RE.sub(r"\1\2<REDACTED>", text)
    text = CONFIG_VALUE_TEXT_RE.sub(r"\1<REDACTED>", text)
    text = KV_SECRET_RE.sub(lambda m: f"{m.group(1)}<REDACTED>", text)
    text = OCPP_PATH_RE.sub(r"\1<CP_ID>", text)
    text = OCPP_CP_MD_RE.sub(r"\1<CP_ID>`", text)
    text = MQTT_TOPIC_ID_RE.sub(r"\1<ID>", text)
    text = MQTT_USER_TOPIC_ID_RE.sub(r"\1<ID>", text)
    if redact_ips:
        text = PRIVATE_IP_RE.sub(r"\1.x", text)
    return text


def redact_obj(obj: Any, redact_ips: bool = False) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl == "charge_points" and isinstance(v, dict):
                # Charge-point ids are dynamic dict keys (often the deviceNo or a
                # serial). Mask them along with the values so they cannot leak.
                out[k] = {
                    f"<CP_ID_{idx}>": redact_obj(val, redact_ips)
                    for idx, val in enumerate(v.values(), 1)
                }
            elif kl == "configurationkey" and isinstance(v, list):
                out[k] = _redact_config_key_list(v, redact_ips)
            elif kl in SENSITIVE_KEYS:
                out[k] = "<REDACTED>"
            elif kl in ("address", "mac") and isinstance(v, str) and MAC_RE.fullmatch(v.strip()):
                out[k] = "XX:XX:XX:XX:XX:XX"
            elif kl in ("ip",) and isinstance(v, str) and redact_ips:
                out[k] = PRIVATE_IP_RE.sub(r"\1.x", v)
            else:
                out[k] = redact_obj(v, redact_ips)
        return out
    if isinstance(obj, list):
        return [redact_obj(v, redact_ips) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj, redact_ips)
    return obj


def redact_file(path: Path, redact_ips: bool = False) -> tuple[str, bool]:
    """Return (redacted_text, parsed_as_json)."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in (".json", ".jsonl"):
        try:
            if path.suffix.lower() == ".jsonl":
                lines = []
                for line in raw.splitlines():
                    if line.strip():
                        lines.append(json.dumps(redact_obj(json.loads(line), redact_ips), ensure_ascii=False))
                return "\n".join(lines) + ("\n" if lines else ""), True
            obj = json.loads(raw)
            return json.dumps(redact_obj(obj, redact_ips), ensure_ascii=False, indent=2), True
        except (json.JSONDecodeError, ValueError):
            pass
    return redact_text(raw, redact_ips), False


def pack_evidence(
    input_dir: str | os.PathLike[str],
    out_zip: str | os.PathLike[str],
    redact_ips: bool = False,
) -> dict[str, Any]:
    src = Path(input_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"evidence directory not found: {src}")
    out = Path(out_zip)
    out.parent.mkdir(parents=True, exist_ok=True)
    files: list[dict[str, Any]] = []
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="rheidon-redact-") as tmp:
        tmp_path = Path(tmp)
        for path in sorted(src.rglob("*")):
            if not path.is_file() or path.name.startswith("."):
                continue
            rel = path.relative_to(src)
            if path.resolve() == out.resolve():
                continue
            dest = tmp_path / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                redacted, is_json = redact_file(path, redact_ips=redact_ips)
                dest.write_text(redacted, encoding="utf-8")
                files.append(
                    {
                        "path": str(rel),
                        "bytes_original": path.stat().st_size,
                        "sha256_original": hashlib.sha256(path.read_bytes()).hexdigest(),
                        "redacted_json": is_json,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{rel}: {type(exc).__name__}: {exc}")
        manifest = {
            "tool": "rheidon_toolkit",
            "redaction": {
                "mac_addresses": True,
                "ble_name_serial_suffixes": True,
                "json_secret_fields": sorted(SENSITIVE_KEYS),
                "private_ip_host_bits": bool(redact_ips),
            },
            "files": files,
            "errors": errors,
        }
        (tmp_path / "redaction-manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(tmp_path.rglob("*")):
                if path.is_file():
                    zf.write(path, path.relative_to(tmp_path))
    return {"out_zip": str(out), "file_count": len(files) + 1, "errors": errors, "manifest": manifest}

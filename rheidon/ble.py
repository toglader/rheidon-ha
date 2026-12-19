"""BLE field tools for the Rheidon WB500 11K (optional dependency: bleak).

Implements the connection/auth/subscribe sequence inferred from app 2.1.7:
  connect -> (FF00: subscribe FF02, wait Ready, PSK auth on FF01) ->
  subscribe C308, wait 2.5 s, subscribe C305 -> optionally query/sync/control.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable

from . import a002

BLEAK_MISSING = (
    "bleak is not installed. Run `pip install -r requirements.txt` (or "
    "`pip install bleak`), or use `ble scan --backend bluetoothctl` for scanning."
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hex(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def _short_uuid(uuid: str) -> str:
    u = a002.norm_uuid(uuid)
    if u.startswith("0000") and u.endswith("-0000-1000-8000-00805f9b34fb"):
        return u[4:8].upper()
    return u.upper()


def _device_dict(device: Any, adv: Any | None) -> dict[str, Any]:
    name = getattr(device, "name", None) or getattr(adv, "local_name", None) or ""
    address = getattr(device, "address", "") or ""
    out: dict[str, Any] = {
        "name": name,
        "address": address,
        "rssi": getattr(adv, "rssi", None) if adv is not None else getattr(device, "rssi", None),
        "model": a002.split_ble_name(name)[0],
        "device_no": a002.split_ble_name(name)[1],
        "allowed_name": a002.is_allowed_name(name),
    }
    if adv is not None:
        mfg = getattr(adv, "manufacturer_data", None) or {}
        out["manufacturer_data"] = {str(k): bytes(v).hex().upper() for k, v in mfg.items()}
        svc_data = getattr(adv, "service_data", None) or {}
        out["service_data"] = {str(k): bytes(v).hex().upper() for k, v in svc_data.items()}
        out["service_uuids"] = list(getattr(adv, "service_uuids", None) or [])
        out["tx_power"] = getattr(adv, "tx_power", None)
    return out


async def scan_ble(timeout: float = 12.0, show_all: bool = False) -> list[dict[str, Any]]:
    """Scan BLE advertisements using bleak."""
    try:
        from bleak import BleakScanner
    except ImportError as exc:  # pragma: no cover - depends on env
        raise RuntimeError(BLEAK_MISSING) from exc

    results: list[dict[str, Any]] = []
    try:
        discovered = await BleakScanner.discover(timeout=timeout, return_adv=True)
        for _addr, pair in discovered.items():
            if isinstance(pair, tuple) and len(pair) == 2:
                dev, adv = pair
            else:  # pragma: no cover - older bleak fallback
                dev, adv = pair, None
            d = _device_dict(dev, adv)
            if show_all or d["allowed_name"]:
                results.append(d)
    except TypeError:  # pragma: no cover - older bleak without return_adv
        devices = await BleakScanner.discover(timeout=timeout)
        for dev in devices:
            d = _device_dict(dev, None)
            if show_all or d["allowed_name"]:
                results.append(d)
    results.sort(key=lambda d: (not d["allowed_name"], -(d.get("rssi") or -999)))
    return results


def scan_bluetoothctl(timeout: float = 12.0, show_all: bool = False) -> list[dict[str, Any]]:
    """Fallback scanner using BlueZ bluetoothctl (no Python BLE dependency)."""
    proc = subprocess.run(
        ["bluetoothctl", "--timeout", str(int(timeout)), "scan", "on"],
        capture_output=True,
        text=True,
        timeout=timeout + 8,
        check=False,
    )
    devices: dict[str, dict[str, Any]] = {}
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if "Device " not in line:
            continue
        # Examples:
        # [NEW] Device AA:BB:CC:DD:EE:FF WB500-11K-12345678
        # [CHG] Device AA:BB:CC:DD:EE:FF RSSI: -60
        marker = "Device "
        tail = line.split(marker, 1)[1]
        parts = tail.split(" ", 1)
        if not parts:
            continue
        address = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        entry = devices.setdefault(
            address,
            {"name": "", "address": address, "rssi": None, "allowed_name": False},
        )
        if rest.startswith("RSSI:"):
            try:
                entry["rssi"] = int(rest.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif rest and not rest.startswith("RSSI"):
            entry["name"] = rest.strip()
        if entry["name"]:
            model, devno = a002.split_ble_name(entry["name"])
            entry["model"] = model
            entry["device_no"] = devno
            entry["allowed_name"] = a002.is_allowed_name(entry["name"])
    out = [d for d in devices.values() if d.get("name")]
    if not show_all:
        out = [d for d in out if d.get("allowed_name")]
    out.sort(key=lambda d: -(d.get("rssi") or -999))
    return out


class RheidonBleSession:
    """Async BLE session implementing A002 + FF00 handshake and frame decoding."""

    def __init__(
        self,
        target: Any,
        auto_ack: bool = True,
        log: Callable[[str], None] | None = None,
        psk_wait: float = 12.0,
        auth_wait: float = 14.0,
    ) -> None:
        self.target = target
        self.auto_ack = auto_ack
        self.log = log or (lambda msg: print(msg, flush=True))
        self.psk_wait = psk_wait
        self.auth_wait = auth_wait

        self.client: Any = None
        self.connected = False
        self.services: dict[str, Any] = {}
        self.chars: dict[str, Any] = {}
        self.gatt: list[dict[str, Any]] = []

        self.events: list[dict[str, Any]] = []
        self.state: dict[str, Any] = {
            "telemetry": None,
            "status": None,
            "params": {},
            "ota_status": None,
            "mode": None,
            "charge_current_amps": None,
            "device_model": None,
            "firmware_version": None,
        }
        self.handshake: dict[str, Any] = {
            "psk_service_present": False,
            "ready_payload": None,
            "ready_timeout": False,
            "auth_required": None,
            "auth_sent": False,
            "auth_ok": None,
            "auth_timeout": False,
        }
        self._ready_fut: asyncio.Future[dict[str, Any]] | None = None
        self._auth_fut: asyncio.Future[bool] | None = None
        self._write_lock = asyncio.Lock()
        self._ack_queue: asyncio.Queue[tuple[int, int]] = asyncio.Queue()
        self._ack_task: asyncio.Task[None] | None = None
        self._subscribed: list[str] = []
        self._notified_uuids: dict[str, str] = {}
        self._last_seq_by_type: dict[int, int] = {}
        self._closed = False

    # -- connection / GATT -------------------------------------------------

    async def connect(self) -> None:
        try:
            from bleak import BleakClient
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(BLEAK_MISSING) from exc
        self.client = BleakClient(self.target, timeout=15.0)
        await self.client.connect()
        self.connected = True
        await self._enumerate_gatt()

    async def _enumerate_gatt(self) -> None:
        self.gatt = []
        self.services = {}
        self.chars = {}
        try:
            services = list(self.client.services)
        except Exception:  # pragma: no cover
            services = []
        for svc in services:
            suuid = a002.norm_uuid(svc.uuid)
            sdict = {
                "uuid": suuid,
                "short": _short_uuid(suuid),
                "characteristics": [],
            }
            self.services[suuid] = svc
            for ch in getattr(svc, "characteristics", []) or []:
                cuuid = a002.norm_uuid(ch.uuid)
                entry = {
                    "uuid": cuuid,
                    "short": _short_uuid(cuuid),
                    "properties": list(getattr(ch, "properties", []) or []),
                    "handle": getattr(ch, "handle", None),
                }
                sdict["characteristics"].append(entry)
                self.chars[cuuid] = ch
            self.gatt.append(sdict)

    def _char_short(self, uuid: str) -> str:
        u = a002.norm_uuid(uuid)
        return _short_uuid(u)

    # -- setup / auth ------------------------------------------------------

    async def setup(self) -> None:
        if not self.connected:
            raise RuntimeError("not connected")
        loop = asyncio.get_running_loop()
        self._ack_task = asyncio.create_task(self._ack_worker())

        has_ff00 = a002.SERVICE_FF00 in self.services
        self.handshake["psk_service_present"] = has_ff00
        if has_ff00:
            ff02 = self.chars.get(a002.CHAR_FF02_NOTIFY)
            if ff02 is None:
                self.log("[warn] FF00 present but FF02 notify characteristic missing")
            else:
                self._ready_fut = loop.create_future()
                await self._start_notify(a002.CHAR_FF02_NOTIFY)
                try:
                    ready = await asyncio.wait_for(self._ready_fut, timeout=self.psk_wait)
                    self.handshake["ready_payload"] = ready
                    self.log(f"[ble] Ready notification: {json.dumps(ready, ensure_ascii=False)}")
                    if a002.ready_requires_psk(ready):
                        self.handshake["auth_required"] = True
                        self._auth_fut = loop.create_future()
                        self.handshake["auth_sent"] = True
                        await self.write(
                            a002.CHAR_FF01_WRITE,
                            a002.auth_payload(),
                            service_hint=a002.SERVICE_FF00,
                        )
                        try:
                            ok = await asyncio.wait_for(self._auth_fut, timeout=self.auth_wait)
                            self.handshake["auth_ok"] = bool(ok)
                        except asyncio.TimeoutError:
                            self.handshake["auth_ok"] = False
                            self.handshake["auth_timeout"] = True
                        self.log(f"[ble] PSK auth ok={self.handshake['auth_ok']}")
                    else:
                        self.handshake["auth_required"] = False
                        self.log("[ble] legacy/no-PSK ready")
                except asyncio.TimeoutError:
                    self.handshake["ready_timeout"] = True
                    self.log(
                        f"[warn] no Ready notification on FF02 within {self.psk_wait:.0f}s; "
                        "continuing without PSK auth"
                    )
        else:
            self.handshake["auth_required"] = False
            self.log("[ble] FF00 service not present — legacy mode (no PSK)")

        # Subscribe C308 first, wait 2.5 s, then C305 (as productPro.vue does).
        if a002.CHAR_C308_STATUS in self.chars:
            await self._start_notify(a002.CHAR_C308_STATUS)
        else:
            self.log("[warn] C308 characteristic not found")
        await asyncio.sleep(2.5)
        if a002.CHAR_C305_REALTIME in self.chars:
            await self._start_notify(a002.CHAR_C305_REALTIME)
        else:
            self.log("[warn] C305 characteristic not found")
        await asyncio.sleep(0.2)

    async def _start_notify(self, uuid: str) -> None:
        u = a002.norm_uuid(uuid)
        if u in self._subscribed:
            return
        char = self.chars.get(u)
        if char is None:
            raise RuntimeError(f"characteristic not found: {_short_uuid(u)}")
        self._notified_uuids[u] = u
        await self.client.start_notify(char, self._on_notify)
        self._subscribed.append(u)
        self.log(f"[ble] subscribed notify {_short_uuid(u)}")

    async def write(
        self,
        uuid: str,
        data: bytes,
        service_hint: str | None = None,
        response: bool | None = None,
    ) -> None:
        if not self.connected:
            raise RuntimeError("not connected")
        u = a002.norm_uuid(uuid)
        char = self.chars.get(u)
        if char is None and service_hint:
            svc = self.services.get(a002.norm_uuid(service_hint))
            if svc:
                for ch in svc.characteristics:
                    cu = a002.norm_uuid(ch.uuid)
                    if cu == u or (u == a002.CHAR_FF01_WRITE and "write" in "".join(ch.properties)):
                        char = ch
                        u = cu
                        break
        if char is None:
            raise RuntimeError(f"characteristic not found for write: {_short_uuid(uuid)}")
        payload = bytes(data)
        props = list(getattr(char, "properties", []) or [])
        if response is None:
            if "write" in props:
                response = True
            elif "write-without-response" in props:
                response = False
            else:
                response = True
        async with self._write_lock:
            self._record_tx(u, payload)
            try:
                await self.client.write_gatt_char(char, payload, response=response)
            except Exception as exc:
                # Some firmwares advertise both write types but only accept one.
                # Only retry the other write type on a clear property/write-type
                # rejection, to avoid duplicating a command on an ambiguous timeout.
                msg = str(exc).lower()
                if any(tok in msg for tok in ("propert", "not support", "write type", "not permitted")):
                    await self.client.write_gatt_char(char, payload, response=not response)
                else:
                    raise
            await asyncio.sleep(0.1)

    # -- notification handling --------------------------------------------

    def _on_notify(self, sender: Any, data: bytearray | bytes) -> None:
        try:
            uuid = a002.norm_uuid(getattr(sender, "uuid", ""))
            raw = bytes(data)
            self._handle_notification(uuid, raw)
        except Exception as exc:  # noqa: BLE001 - never break bleak callback
            self.log(f"[warn] notify handler error: {type(exc).__name__}: {exc}")

    def _record_tx(self, uuid: str, data: bytes) -> None:
        self.events.append(
            {
                "ts": _now_iso(),
                "dir": "tx",
                "char": _short_uuid(uuid),
                "hex": _hex(data),
                "decoded": {"type": "write", "char": _short_uuid(uuid)},
            }
        )

    def _handle_notification(self, uuid: str, raw: bytes) -> None:
        short = _short_uuid(uuid)
        event: dict[str, Any] = {
            "ts": _now_iso(),
            "dir": "rx",
            "char": short,
            "hex": _hex(raw),
            "decoded": None,
        }
        if short == "FF02":
            obj = a002.decode_json_notification(raw)
            event["decoded"] = {"type": "json", "payload": obj} if obj is not None else {"type": "raw"}
            if obj is not None:
                self._handle_ff02_json(obj)
        elif short in ("C305", "C308", "E003"):
            decoded = a002.parse_frame(raw)
            event["decoded"] = decoded
            self._update_state(short, raw, decoded)
            if short == "C308" and self.auto_ack:
                dtype = decoded.get("type")
                cmd = raw[0] if raw else None
                if dtype in ("status_report", "parameter_report", "ota_status") and "seq" in decoded and cmd is not None:
                    seq = int(decoded["seq"]) & 0xFFFF
                    self._ack_queue.put_nowait((seq, cmd))
        else:
            event["decoded"] = {"type": "raw"}
        self.events.append(event)

        # Compact live log line
        decoded = event.get("decoded") or {}
        if short == "C305" and decoded.get("type") == "telemetry":
            phases = decoded.get("phases", [])
            phase_txt = " | ".join(
                f"L{i+1}: {p['voltage']}V {p['current']}A {p['power']}kW {p['kwh']}kWh"
                for i, p in enumerate(phases)
            )
            self.log(f"[rx C305] {phase_txt}")
        elif short == "C308" and decoded.get("type") == "status_report":
            self.log(
                f"[rx C308] status={decoded['status_code']} ({decoded['status_name']}) "
                f"err={decoded['error_code']} seq={decoded['seq']} sum_ok={decoded['checksum_ok']}"
            )
        elif short == "C308" and decoded.get("type") == "parameter_report":
            self.log(
                f"[rx C308] param {decoded.get('param_id')} ({decoded.get('kind')}) seq={decoded['seq']} "
                f"sum_ok={decoded['checksum_ok']} data={decoded.get('data_hex')}"
            )
        elif short == "C308" and decoded.get("type") == "config_response":
            self.log(
                f"[rx C308] config response cmd={decoded['cmd']} status={decoded['status']} "
                f"error={decoded['error_name']} sum_ok={decoded['checksum_ok']}"
            )
        elif short == "FF02":
            self.log(f"[rx FF02] {json.dumps(decoded.get('payload'), ensure_ascii=False)}")
        else:
            self.log(f"[rx {short}] {_hex(raw)}")

    def _handle_ff02_json(self, obj: dict[str, Any]) -> None:
        if obj.get("message") == "Ready" and self._ready_fut and not self._ready_fut.done():
            self._ready_fut.set_result(obj)
        if obj.get("type") == "auth":
            ok = obj.get("status") == 1
            if self._auth_fut and not self._auth_fut.done():
                self._auth_fut.set_result(ok)

    def _update_state(self, short: str, raw: bytes, decoded: dict[str, Any]) -> None:
        dtype = decoded.get("type")
        if dtype == "telemetry":
            self.state["telemetry"] = decoded
        elif dtype == "status_report":
            self.state["status"] = decoded
        elif dtype == "ota_status":
            self.state["ota_status"] = decoded
        elif dtype == "parameter_report":
            pid = decoded.get("param_id")
            if pid is not None:
                self.state["params"][str(pid)] = decoded
            if pid == 1:
                self.state["mode"] = decoded.get("mode")
            elif pid == 2:
                self.state["charge_current_amps"] = decoded.get("amps")
            elif pid == 12:
                self.state["delay_charging"] = {
                    "hours": decoded.get("hours"),
                    "minutes": decoded.get("minutes"),
                    "seconds": decoded.get("seconds"),
                    "text": decoded.get("text"),
                }
            elif pid == 13:
                self.state["firmware_version"] = decoded.get("version")
            elif pid == 14:
                self.state["device_model"] = decoded.get("model")
            elif pid == 16:
                self.state["plug_now"] = decoded.get("enabled")
        elif dtype == "config_response":
            self.state["last_config_response"] = decoded

    async def _ack_worker(self) -> None:
        try:
            while True:
                seq, cmd = await self._ack_queue.get()
                try:
                    # The app acknowledges sequenced reports after 300-600 ms.
                    await asyncio.sleep(0.4)
                    if a002.CHAR_C309_CONFIRM in self.chars:
                        await self.write(a002.CHAR_C309_CONFIRM, a002.ack_report(seq, cmd))
                except Exception as exc:  # noqa: BLE001
                    self.log(f"[warn] ACK failed seq={seq}: {exc}")
                finally:
                    self._ack_queue.task_done()
        except asyncio.CancelledError:
            pass

    # -- commands ----------------------------------------------------------

    async def query_firmware(self) -> None:
        self.log("[tx C307] query firmware version")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_query_firmware_version())

    async def sync_time(self) -> None:
        t = a002.local_epoch()
        self.log(f"[tx C307] sync time local_epoch={t}")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_sync_time())

    async def set_current(self, amps: int) -> None:
        self.log(f"[tx C307] set current {amps} A")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_change_current(amps))

    async def set_mode(self, mode: int | str) -> None:
        self.log(f"[tx C307] set mode {mode}")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_set_charge_mode(mode))

    async def set_delay(self, h: int, m: int, s: int) -> None:
        self.log(f"[tx C307] set delay {h:02d}:{m:02d}:{s:02d}")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_set_delay(h, m, s))

    async def set_plug_now(self, enable: bool) -> None:
        self.log(f"[tx C307] plug-now {'on' if enable else 'off'}")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_set_plug_now(enable))

    async def start_charging(self, amps: int) -> None:
        # Mirror app's cancelDelayAndStartCharging: clear delay, wait 200 ms, start.
        self.log("[tx C307] cancel delay (0,0,0)")
        await self.write(a002.CHAR_C307_CONFIG, a002.cmd_set_delay(0, 0, 0))
        await asyncio.sleep(0.2)
        self.log(f"[tx C306] start charging {amps} A")
        await self.write(a002.CHAR_C306_CONTROL, a002.cmd_start_charging(amps))

    async def stop_charging(self) -> None:
        self.log("[tx C306] stop charging")
        await self.write(a002.CHAR_C306_CONTROL, a002.cmd_stop_charging())

    async def whitelist_query(self) -> None:
        self.log("[tx FF02] whitelist status query")
        await self.write(a002.CHAR_FF02_NOTIFY, a002.whitelist_query(), service_hint=a002.SERVICE_FF00)

    # -- lifecycle ---------------------------------------------------------

    async def listen(self, duration: float) -> None:
        await asyncio.sleep(duration)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._ack_task:
            self._ack_task.cancel()
            try:
                await self._ack_task
            except (asyncio.CancelledError, Exception):
                pass
        if self.client is not None:
            try:
                if self.connected:
                    await self.client.disconnect()
            except Exception:  # noqa: BLE001
                pass
        self.connected = False

    def snapshot(self) -> dict[str, Any]:
        return {
            "gatt": self.gatt,
            "handshake": self.handshake,
            "subscribed": [_short_uuid(u) for u in self._subscribed],
            "state": self.state,
            "events": self.events,
        }


async def resolve_target(
    address: str | None,
    name_suffix: str | None,
    scan_timeout: float = 12.0,
    backend: str = "auto",
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Resolve a BLE address from --address or by scanning/--name-suffix."""
    log = log or (lambda msg: print(msg, flush=True))
    if address:
        return {"address": address, "name": "", "source": "argument"}
    devices: list[dict[str, Any]] = []
    if backend == "bluetoothctl":
        devices = await asyncio.to_thread(scan_bluetoothctl, scan_timeout)
    else:
        try:
            devices = await scan_ble(timeout=scan_timeout)
        except RuntimeError:
            if backend == "auto":
                log("[warn] bleak unavailable, falling back to bluetoothctl scan")
                devices = await asyncio.to_thread(scan_bluetoothctl, scan_timeout)
            else:
                raise
    if name_suffix:
        matches = [
            d for d in devices
            if d.get("device_no") == name_suffix or d.get("name", "").endswith(name_suffix)
            or name_suffix in d.get("name", "")
        ]
    else:
        matches = [d for d in devices if d.get("allowed_name")]
    if not matches:
        raise RuntimeError(
            "no matching BLE device found. Seen: "
            + json.dumps(devices, ensure_ascii=False)
        )
    if len(matches) > 1:
        exact = [d for d in matches if d.get("device_no") == name_suffix]
        if len(exact) == 1:
            matches = exact
        else:
            raise RuntimeError(
                "multiple matching BLE devices; pass --name-suffix or --address: "
                + json.dumps([(d.get("name"), d.get("address")) for d in matches], ensure_ascii=False)
            )
    target = matches[0]
    log(f"[ble] using target {target.get('name')} ({target.get('address')})")
    return {
        "address": target["address"],
        "name": target.get("name", ""),
        "rssi": target.get("rssi"),
        "source": "scan",
    }

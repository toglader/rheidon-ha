"""Minimal OCPP 1.6J central-system listener (stdlib only).

The Rheidon+ 2.1.7 app exposes "External management" / OCPP settings for newer
WB500-11K revisions (models such as WB500-11K-Plus, -D, -E, -F).  When enabled,
the charger opens an outbound WebSocket to the configured server URL.  That lets
a laptop on the same LAN act as a local CSMS without any open port on the
charger and without BLE.

This module implements just enough WebSocket (RFC 6455) and OCPP 1.6J JSON to:
  * accept a charge point WebSocket connection on any path,
  * answer BootNotification / Heartbeat / StatusNotification / Authorize /
    StartTransaction / StopTransaction / MeterValues / DataTransfer,
  * log every frame and decode MeterValues/status into a compact state snapshot,
  * optionally issue read-only GetConfiguration or opt-in control commands.

It is an investigation probe, not a production CSMS.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HTTP_HEADER = 65536


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def ws_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def build_client_text_frame(text: str, mask: bool = True) -> bytes:
    """Encode a single masked (default) client text frame. Useful for tests."""
    payload = text.encode("utf-8")
    header = bytearray([0x81])
    mask_bit = 0x80 if mask else 0
    n = len(payload)
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header += struct.pack("!H", n)
    else:
        header.append(mask_bit | 127)
        header += struct.pack("!Q", n)
    if not mask:
        return bytes(header) + payload
    key = b"\x12\x34\x56\x78"
    header += key
    masked = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _build_server_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    b1 = (0x80 if fin else 0) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        head = bytes([b1, n])
    elif n < 65536:
        head = bytes([b1, 126]) + struct.pack("!H", n)
    else:
        head = bytes([b1, 127]) + struct.pack("!Q", n)
    return head + payload


class WebSocketConnection:
    """Small server-side RFC 6455 connection (text frames only)."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        path: str,
        headers: dict[str, str],
        peer: str,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.path = path
        self.headers = headers
        self.peer = peer
        self.closed = False
        self._write_lock = asyncio.Lock()
        self._fragments: list[bytes] = []
        self._fragment_opcode: int | None = None

    async def send_text(self, text: str) -> None:
        await self._send_frame(0x1, text.encode("utf-8"))

    async def send_pong(self, payload: bytes = b"") -> None:
        await self._send_frame(0xA, payload)

    async def send_ping(self, payload: bytes = b"") -> None:
        await self._send_frame(0x9, payload)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        self.closed = True
        payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
        try:
            async with self._write_lock:
                if not self.writer.is_closing():
                    self.writer.write(_build_server_frame(0x8, payload))
                    await self.writer.drain()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed:
            return
        async with self._write_lock:
            if self.writer.is_closing():
                self.closed = True
                return
            self.writer.write(_build_server_frame(opcode, payload))
            await self.writer.drain()

    async def _read_exact(self, n: int) -> bytes | None:
        try:
            return await self.reader.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return None

    async def recv_text(self) -> str | None:
        """Return the next complete text message, or None on close/EOF."""
        while True:
            head = await self._read_exact(2)
            if head is None:
                return None
            b1, b2 = head[0], head[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                ext = await self._read_exact(2)
                if ext is None:
                    return None
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = await self._read_exact(8)
                if ext is None:
                    return None
                length = struct.unpack("!Q", ext)[0]
            if length > 4 * 1024 * 1024:
                # OCPP frames are tiny; refuse absurd lengths.
                await self.close(1009, "message too big")
                return None
            mask_key = b""
            if masked:
                key = await self._read_exact(4)
                if key is None:
                    return None
                mask_key = key
            payload = await self._read_exact(length) if length else b""
            if payload is None:
                return None
            if masked and payload:
                payload = bytes(
                    b ^ mask_key[i % 4] for i, b in enumerate(payload)
                )

            if opcode == 0x8:  # close
                await self.close()
                return None
            if opcode == 0x9:  # ping
                await self.send_pong(payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode in (0x1, 0x0):
                if opcode == 0x1:
                    self._fragments = [payload]
                    self._fragment_opcode = 0x1
                elif self._fragment_opcode == 0x1:
                    self._fragments.append(payload)
                else:
                    continue
                if fin:
                    data = b"".join(self._fragments)
                    self._fragments = []
                    self._fragment_opcode = None
                    try:
                        return data.decode("utf-8")
                    except UnicodeDecodeError:
                        return data.decode("utf-8", errors="replace")
                continue
            # Binary and reserved opcodes are not used by OCPP JSON.
            if fin:
                continue


async def accept_websocket(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    timeout: float = 10.0,
) -> WebSocketConnection | None:
    """Read an HTTP upgrade request and reply 101 Switching Protocols."""
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    except Exception:  # noqa: BLE001 - malformed / idle client
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
        return None
    text = raw.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    request_line = lines[0] if lines else ""
    parts = request_line.split(" ")
    if len(parts) < 2:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()
        return None
    target = parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    key = headers.get("sec-websocket-key")
    if not key:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()
        return None
    accept = ws_accept(key)
    protocols_raw = headers.get("sec-websocket-protocol", "")
    offered = [p.strip() for p in protocols_raw.split(",") if p.strip()]
    chosen = ""
    if offered:
        for pref in ("ocpp1.6", "ocpp1.6j", "ocpp2.0.1", "ocpp2.0"):
            if pref in offered:
                chosen = pref
                break
        if not chosen:
            chosen = offered[0]
    response = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {accept}",
    ]
    if chosen:
        response.append(f"Sec-WebSocket-Protocol: {chosen}")
    response.append("")
    response.append("")
    writer.write("\r\n".join(response).encode("ascii"))
    await writer.drain()
    peer_info = writer.get_extra_info("peername")
    peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
    path = urlsplit(target).path or "/"
    return WebSocketConnection(reader, writer, path, headers, peer)


def charge_point_id_from_path(path: str) -> str:
    """Use the final non-empty path segment as charge point identity.

    Accepts `/ocpp/<id>`, `/<id>`, or `/` (falls back to "unknown").
    """
    segments = [s for s in path.split("/") if s]
    return unquote(segments[-1]) if segments else "unknown"


class OcppProbeServer:
    """OCPP 1.6J listener for field verification."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 9000,
        log: Callable[[str], None] | None = None,
        get_config: list[str] | None = None,
        set_current: int | None = None,
        remote_start: str | None = None,
        remote_stop: bool = False,
        transaction_id: int | None = None,
        connector: int = 1,
        boot_interval: int = 30,
        command_timeout: float = 8.0,
    ) -> None:
        self.host = host
        self.port = port
        self.log = log or (lambda msg: print(msg, flush=True))
        self.get_config = get_config or []
        self.set_current = set_current
        self.remote_start = remote_start
        self.remote_stop = remote_stop
        self.transaction_id = transaction_id
        self.connector = connector
        self.boot_interval = boot_interval
        self.command_timeout = command_timeout

        self.events: list[dict[str, Any]] = []
        self.connections: list[dict[str, Any]] = []
        self.state: dict[str, Any] = {"charge_points": {}}
        self._server: asyncio.AbstractServer | None = None
        self._stop_event = asyncio.Event()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._active: set[WebSocketConnection] = set()
        self._pending: dict[tuple[str, str], asyncio.Future[Any]] = {}
        self._pending_actions: dict[tuple[str, str], str] = {}
        self._cp_by_id: dict[str, WebSocketConnection] = {}
        self._boot_done: set[str] = set()
        self._next_message_id = 0
        self._next_transaction_id = 1001
        self._closed = False

    # -- event logging -----------------------------------------------------

    def _record(self, event: dict[str, Any]) -> None:
        event.setdefault("ts", _now_iso())
        self.events.append(event)

    def _call_event(
        self,
        cp_id: str,
        direction: str,
        kind: str,
        unique_id: str,
        action: str | None = None,
        payload: Any = None,
        **extra: Any,
    ) -> None:
        ev: dict[str, Any] = {
            "type": "ocpp",
            "cp_id": cp_id,
            "direction": direction,
            "kind": kind,
            "unique_id": unique_id,
        }
        if action is not None:
            ev["action"] = action
        if payload is not None:
            ev["payload"] = payload
        ev.update(extra)
        self._record(ev)

    def _cp_state(self, cp_id: str) -> dict[str, Any]:
        return self.state["charge_points"].setdefault(
            cp_id,
            {
                "boot": None,
                "boot_response": None,
                "last_heartbeat": None,
                "statuses": {},
                "last_meter_values": None,
                "transactions": [],
                "commands": [],
            },
        )

    # -- server lifecycle --------------------------------------------------

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port, limit=MAX_HTTP_HEADER
        )
        sockets = self._server.sockets or []
        if sockets:
            self.port = sockets[0].getsockname()[1]
        self.log(
            f"[ocpp] listening on ws://{self.host}:{self.port}/ocpp "
            "(charge point appends its deviceNo or connects to /; any path accepted)"
        )

    async def stop(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        for ws in list(self._active):
            try:
                await ws.close(1001, "probe shutting down")
            except Exception:  # noqa: BLE001
                pass
        for task in list(self._tasks):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.cancel()
        self._pending.clear()
        self._pending_actions.clear()

    async def run(self, duration: float = 0.0) -> None:
        await self.start()
        try:
            if duration and duration > 0:
                await asyncio.wait_for(self._stop_event.wait(), timeout=duration)
            else:
                await self._stop_event.wait()
        except asyncio.TimeoutError:
            pass
        finally:
            await self.stop()

    def request_stop(self) -> None:
        self._stop_event.set()

    # -- connection handling ----------------------------------------------

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ws = await accept_websocket(reader, writer)
        if ws is None:
            return
        cp_id = charge_point_id_from_path(ws.path)
        self._active.add(ws)
        self._cp_by_id[cp_id] = ws
        conn_event = {
            "type": "connection",
            "cp_id": cp_id,
            "peer": ws.peer,
            "path": ws.path,
            "subprotocol": ws.headers.get("sec-websocket-protocol"),
        }
        self.connections.append(conn_event)
        self._record(conn_event)
        self.log(f"[ocpp] connect cp={cp_id} peer={ws.peer} path={ws.path}")
        try:
            while True:
                text = await ws.recv_text()
                if text is None:
                    break
                await self._handle_text(cp_id, ws, text)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._record(
                {
                    "type": "error",
                    "cp_id": cp_id,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            self.log(f"[ocpp] connection error cp={cp_id}: {type(exc).__name__}: {exc}")
        finally:
            self._active.discard(ws)
            if self._cp_by_id.get(cp_id) is ws:
                self._cp_by_id.pop(cp_id, None)
            self._record(
                {"type": "disconnect", "cp_id": cp_id, "peer": ws.peer, "path": ws.path}
            )
            self.log(f"[ocpp] disconnect cp={cp_id}")
            await ws.close()

    async def _handle_text(
        self, cp_id: str, ws: WebSocketConnection, text: str
    ) -> None:
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            self._record({"type": "raw", "cp_id": cp_id, "text": text[:2000]})
            self.log(f"[ocpp] non-JSON frame cp={cp_id}: {text[:200]!r}")
            return
        if not isinstance(msg, list) or len(msg) < 3:
            self._record({"type": "raw", "cp_id": cp_id, "text": text[:2000]})
            return
        msg_type = msg[0]
        if msg_type == 2 and len(msg) >= 4:
            unique_id = str(msg[1])
            action = str(msg[2])
            payload = msg[3] if isinstance(msg[3], dict) else {}
            self._call_event(cp_id, "in", "call", unique_id, action, payload)
            self._log_call(cp_id, "in", action, payload)
            result, error = self._answer_call(cp_id, ws, action, payload)
            if error is not None:
                code, description = error
                await ws.send_text(
                    json.dumps([4, unique_id, code, description, {}], ensure_ascii=False)
                )
                self._call_event(
                    cp_id,
                    "out",
                    "callerror",
                    unique_id,
                    action,
                    {"errorCode": code, "errorDescription": description},
                )
            else:
                await ws.send_text(
                    json.dumps([3, unique_id, result], ensure_ascii=False)
                )
                self._call_event(
                    cp_id, "out", "callresult", unique_id, action, result
                )
            if action == "BootNotification" and error is None:
                self._schedule_after_boot(cp_id, ws)
            if action == "StartTransaction" and error is None and self.remote_stop:
                txid = result.get("transactionId") if isinstance(result, dict) else None
                if txid is not None and self.transaction_id is None:
                    self._spawn(self._remote_stop_later(cp_id, int(txid), delay=3.0))
        elif msg_type == 3 and len(msg) >= 3:
            unique_id = str(msg[1])
            payload = msg[2] if isinstance(msg[2], dict) else {}
            action = self._pending_actions.get((cp_id, unique_id))
            self._call_event(cp_id, "in", "callresult", unique_id, action, payload)
            self._resolve_pending(cp_id, unique_id, payload, None)
        elif msg_type == 4 and len(msg) >= 3:
            unique_id = str(msg[1])
            error = {
                "errorCode": msg[2],
                "errorDescription": msg[3] if len(msg) > 3 else "",
                "errorDetails": msg[4] if len(msg) > 4 else {},
            }
            action = self._pending_actions.get((cp_id, unique_id))
            self._call_event(cp_id, "in", "callerror", unique_id, action, error)
            self._resolve_pending(cp_id, unique_id, None, error)
        else:
            self._record({"type": "raw", "cp_id": cp_id, "text": text[:2000]})

    def _log_call(
        self, cp_id: str, direction: str, action: str, payload: dict[str, Any]
    ) -> None:
        if action == "BootNotification":
            self.log(
                f"[ocpp] BootNotification cp={cp_id} vendor={payload.get('chargePointVendor')!r} "
                f"model={payload.get('chargePointModel')!r} fw={payload.get('firmwareVersion')!r}"
            )
        elif action == "StatusNotification":
            self.log(
                f"[ocpp] StatusNotification cp={cp_id} connector={payload.get('connectorId')} "
                f"status={payload.get('status')} error={payload.get('errorCode')}"
            )
        elif action == "MeterValues":
            mv = payload.get("meterValue") or []
            vals: list[str] = []
            if isinstance(mv, list):
                for item in mv:
                    if isinstance(item, dict):
                        for sv in item.get("sampledValue") or []:
                            if isinstance(sv, dict):
                                vals.append(
                                    f"{sv.get('measurand', 'Energy.Active.Import.Register')}"
                                    f"={sv.get('value')}{sv.get('unit', '')}"
                                )
            self.log(
                f"[ocpp] MeterValues cp={cp_id} connector={payload.get('connectorId')} "
                + (", ".join(vals[:8]) or "(no sampled values)")
            )
        elif action in ("StartTransaction", "StopTransaction", "Authorize"):
            self.log(f"[ocpp] {action} cp={cp_id} payload={payload}")
        elif action == "Heartbeat":
            self.log(f"[ocpp] Heartbeat cp={cp_id}")
        else:
            self.log(
                f"[ocpp] {direction} {action} cp={cp_id} payload={payload}"
            )

    # -- OCPP call handling ------------------------------------------------

    def _answer_call(
        self,
        cp_id: str,
        ws: WebSocketConnection,
        action: str,
        payload: dict[str, Any],
    ) -> tuple[dict[str, Any], tuple[str, str] | None]:
        cp = self._cp_state(cp_id)
        now = _now_iso()
        if action == "BootNotification":
            boot_response = {
                "status": "Accepted",
                "currentTime": now,
                "interval": self.boot_interval,
            }
            cp["boot"] = payload
            cp["boot_response"] = boot_response
            self._boot_done.discard(cp_id)
            return boot_response, None
        if action == "Heartbeat":
            cp["last_heartbeat"] = now
            return {"currentTime": now}, None
        if action == "StatusNotification":
            connector = str(payload.get("connectorId", "0"))
            cp["statuses"][connector] = {
                "status": payload.get("status"),
                "errorCode": payload.get("errorCode"),
                "info": payload.get("info"),
                "vendorId": payload.get("vendorId"),
                "vendorErrorCode": payload.get("vendorErrorCode"),
                "timestamp": payload.get("timestamp"),
            }
            return {}, None
        if action == "Authorize":
            return {"idTagInfo": {"status": "Accepted"}}, None
        if action == "StartTransaction":
            txid = self._next_transaction_id
            self._next_transaction_id += 1
            cp["transactions"].append(
                {
                    "transactionId": txid,
                    "event": "StartTransaction",
                    "connectorId": payload.get("connectorId"),
                    "idTag": payload.get("idTag"),
                    "meterStart": payload.get("meterStart"),
                    "timestamp": payload.get("timestamp"),
                    "reservationId": payload.get("reservationId"),
                    "ts": now,
                }
            )
            return {"transactionId": txid, "idTagInfo": {"status": "Accepted"}}, None
        if action == "StopTransaction":
            cp["transactions"].append(
                {
                    "transactionId": payload.get("transactionId"),
                    "event": "StopTransaction",
                    "meterStop": payload.get("meterStop"),
                    "timestamp": payload.get("timestamp"),
                    "reason": payload.get("reason"),
                    "ts": now,
                }
            )
            return {"idTagInfo": {"status": "Accepted"}}, None
        if action == "MeterValues":
            cp["last_meter_values"] = payload
            return {}, None
        if action == "DataTransfer":
            return {"status": "Accepted"}, None
        if action in (
            "FirmwareStatusNotification",
            "DiagnosticsStatusNotification",
            "SecurityEventNotification",
        ):
            return {}, None
        return {}, ("NotImplemented", f"Action {action} is not implemented by this probe")

    # -- server-initiated calls -------------------------------------------

    def _next_id(self) -> str:
        self._next_message_id += 1
        return f"rheidon-{self._next_message_id}"

    def _resolve_pending(
        self,
        cp_id: str,
        unique_id: str,
        result: dict[str, Any] | None,
        error: dict[str, Any] | None,
    ) -> None:
        fut = self._pending.pop((cp_id, unique_id), None)
        self._pending_actions.pop((cp_id, unique_id), None)
        if fut is None or fut.done():
            return
        if error is not None:
            fut.set_result({"error": error})
        else:
            fut.set_result(result or {})

    async def _send_call(
        self,
        cp_id: str,
        ws: WebSocketConnection,
        action: str,
        payload: dict[str, Any],
        timeout: float | None = None,
    ) -> dict[str, Any]:
        unique_id = self._next_id()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self._pending[(cp_id, unique_id)] = fut
        self._pending_actions[(cp_id, unique_id)] = action
        self._call_event(cp_id, "out", "call", unique_id, action, payload)
        self.log(f"[ocpp] -> {action} cp={cp_id} payload={payload}")
        await ws.send_text(json.dumps([2, unique_id, action, payload], ensure_ascii=False))
        try:
            result = await asyncio.wait_for(
                fut, timeout=timeout or self.command_timeout
            )
        except asyncio.TimeoutError:
            self._pending.pop((cp_id, unique_id), None)
            self._pending_actions.pop((cp_id, unique_id), None)
            result = {"error": {"errorCode": "Timeout", "errorDescription": "no reply"}}
            self._record(
                {
                    "type": "command_timeout",
                    "cp_id": cp_id,
                    "action": action,
                    "unique_id": unique_id,
                }
            )
            self.log(f"[ocpp] {action} cp={cp_id} timed out")
        self._cp_state(cp_id)["commands"].append(
            {"action": action, "unique_id": unique_id, "request": payload, "result": result}
        )
        if isinstance(result, dict) and "error" in result:
            self.log(f"[ocpp] <- {action} cp={cp_id} error={result['error']}")
        else:
            self.log(f"[ocpp] <- {action} cp={cp_id} result={result}")
        return result if isinstance(result, dict) else {}

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _schedule_after_boot(self, cp_id: str, ws: WebSocketConnection) -> None:
        if cp_id in self._boot_done:
            return
        self._boot_done.add(cp_id)
        self._spawn(self._run_after_boot(cp_id, ws))

    async def _run_after_boot(self, cp_id: str, ws: WebSocketConnection) -> None:
        await asyncio.sleep(0.25)
        if ws.closed:
            return
        if self.get_config:
            await self._send_call(cp_id, ws, "GetConfiguration", {"key": self.get_config})
        if self.set_current is not None:
            await self._send_call(
                cp_id, ws, "SetChargingProfile", self._charging_profile_payload()
            )
        if self.remote_start:
            payload: dict[str, Any] = {
                "connectorId": self.connector,
                "idTag": self.remote_start,
            }
            await self._send_call(cp_id, ws, "RemoteStartTransaction", payload)
        if self.remote_stop:
            txid = self.transaction_id
            if txid is None:
                txs = [
                    t
                    for t in self._cp_state(cp_id).get("transactions", [])
                    if t.get("event") == "StartTransaction"
                ]
                if txs:
                    txid = txs[-1].get("transactionId")
            if txid is not None:
                await self._send_call(
                    cp_id, ws, "RemoteStopTransaction", {"transactionId": int(txid)}
                )
            else:
                self._record(
                    {
                        "type": "note",
                        "cp_id": cp_id,
                        "note": "remote stop requested but no transaction id known yet; "
                        "will stop after the next StartTransaction if the session stays open",
                    }
                )

    async def _remote_stop_later(
        self, cp_id: str, transaction_id: int, delay: float = 3.0
    ) -> None:
        await asyncio.sleep(delay)
        ws = self._cp_by_id.get(cp_id)
        if ws is None or ws.closed:
            return
        await self._send_call(
            cp_id, ws, "RemoteStopTransaction", {"transactionId": transaction_id}
        )

    def _charging_profile_payload(self) -> dict[str, Any]:
        amps = float(self.set_current or 0)
        return {
            "connectorId": self.connector,
            "csChargingProfiles": {
                "chargingProfileId": 1,
                "stackLevel": 1,
                "chargingProfilePurpose": "TxDefaultProfile",
                "chargingProfileKind": "Absolute",
                "chargingSchedule": {
                    "startSchedule": _now_iso(),
                    "duration": 86400,
                    "chargingRateUnit": "A",
                    "chargingSchedulePeriod": [
                        {"startPeriod": 0, "limit": amps, "numberPhases": 3}
                    ],
                },
            },
        }

    # -- result snapshot / rendering --------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return {
            "timestamp_utc": _now_iso(),
            "listen": {"host": self.host, "port": self.port},
            "connections": self.connections,
            "state": self.state,
            "events": self.events,
        }


def render_markdown(result: dict[str, Any]) -> str:
    lines: list[str] = ["# Rheidon OCPP probe", ""]
    lines.append(f"- Timestamp (UTC): `{result.get('timestamp_utc')}`")
    listen = result.get("listen", {})
    lines.append(f"- Listener: `{listen.get('host')}:{listen.get('port')}`")
    conns = result.get("connections", [])
    lines.append(f"- Connections: `{len(conns)}`")
    for c in conns:
        lines.append(
            f"  - cp=`{c.get('cp_id')}` peer=`{c.get('peer')}` path=`{c.get('path')}` "
            f"subprotocol=`{c.get('subprotocol')}`"
        )
    lines.append("")

    lines.append("## Charge point state")
    cps = result.get("state", {}).get("charge_points", {})
    if not cps:
        lines.append("- No OCPP requests received from a charge point.")
    for cp_id, cp in cps.items():
        lines.append(f"### Charge point cp=`{cp_id}`")
        boot = cp.get("boot") or {}
        if boot:
            lines.append(
                f"- Boot: vendor=`{boot.get('chargePointVendor')}` model=`{boot.get('chargePointModel')}` "
                f"serial=`{boot.get('chargePointSerialNumber')}` fw=`{boot.get('firmwareVersion')}` "
                f"iccid=`{boot.get('iccid')}`"
            )
        statuses = cp.get("statuses") or {}
        if statuses:
            lines.append("- Connector statuses:")
            for cid, st in sorted(statuses.items()):
                lines.append(
                    f"  - connector {cid}: status=`{st.get('status')}` errorCode=`{st.get('errorCode')}`"
                )
        mv = cp.get("last_meter_values")
        if mv:
            lines.append("- Last MeterValues:")
            lines.append("```json")
            lines.append(json.dumps(mv, indent=2, ensure_ascii=False)[:4000])
            lines.append("```")
        txs = cp.get("transactions") or []
        if txs:
            lines.append("- Transactions:")
            for tx in txs:
                lines.append(f"  - `{json.dumps(tx, ensure_ascii=False)}`")
        commands = cp.get("commands") or []
        if commands:
            lines.append("- Server commands:")
            for cmd in commands:
                lines.append(
                    f"  - {cmd.get('action')}: request=`{json.dumps(cmd.get('request'), ensure_ascii=False)}` "
                    f"result=`{json.dumps(cmd.get('result'), ensure_ascii=False)}`"
                )
        lines.append("")

    lines.append("## Event timeline")
    for ev in result.get("events", []):
        etype = ev.get("type")
        ts = ev.get("ts")
        if etype == "ocpp":
            action = ev.get("action") or ev.get("kind")
            payload = ev.get("payload")
            payload_txt = json.dumps(payload, ensure_ascii=False) if payload is not None else ""
            if len(payload_txt) > 400:
                payload_txt = payload_txt[:400] + "…"
            lines.append(
                f"- `{ts}` cp=`{ev.get('cp_id')}` {ev.get('direction')} **{ev.get('kind')}** "
                f"{action} {payload_txt}"
            )
        elif etype == "connection":
            lines.append(f"- `{ts}` connection cp=`{ev.get('cp_id')}` peer=`{ev.get('peer')}` path=`{ev.get('path')}`")
        elif etype in ("disconnect", "error", "note", "raw"):
            lines.append(f"- `{ts}` {etype} cp=`{ev.get('cp_id')}` {json.dumps(ev, ensure_ascii=False)[:400]}")
    lines.append("")
    return "\n".join(lines)

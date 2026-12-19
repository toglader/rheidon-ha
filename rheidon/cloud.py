"""Cloud fallback client for the Rheidon+ HTTP API and MQTT-over-WebSocket feed.

Everything here uses the Python standard library.  The app's shared MQTT broker
credential is embedded in the official Android bundle; it is treated as a
secret for evidence-output purposes and can be overridden with environment
variables or CLI flags.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from . import __version__

API_BASE_URL = "https://api.rheidon-tech.com"
API_PREFIX = "/app-api"

# Endpoints observed in the Rheidon+ 2.1.7 app bundle.
PATH_LOGIN = "/app-api/user/login"
PATH_LIST = "/app-api/rt/rt-device-bind-user/list"
PATH_LIST2 = "/app-api/rt/rt-device-bind-user/list2"
PATH_DETAIL = "/app-api/rt/rt-device-bind-user/detail"
PATH_SET_CURRENT = "/app-api/rt/rt-device/set/charge/current"
PATH_SET_MODE = "/app-api/rt/rt-device/set/charge/modeType"
PATH_SET_DELAY = "/app-api/rt/rt-device/set/charge/delay"
PATH_SET_DELAY2 = "/app-api/rt/rt-device/set/charge/delay2"
PATH_START = "/app-api/rt/rt-device/start/charging"
PATH_STOP = "/app-api/rt/rt-device/end/charging"
PATH_PLUG_NOW = "/app-api/rt/rt-device/editPlugNow"

# MQTT-over-WebSocket feed used by the app (mqtt.js connected with wxs://).
MQTT_WS_URL = "wss://mqtt.rheidon-tech.com/mqtt"
MQTT_HOST = "mqtt.rheidon-tech.com"
MQTT_PORT = 443
MQTT_PATH = "/mqtt"
MQTT_SHARED_USERNAME = "device2"
MQTT_SHARED_PASSWORD = "$w3J9$!L#Tx(,7nHm1RmSeGAR"

MQTT_DEVICE_TOPIC_SUFFIXES = (
    "app",
    "meter",
    "changeModeType",
    "chargeCurrent",
    "progress",
    "antiTheftStatus",
    "lockStatus",
    "notice",
    "error",
    "net",
    "refresh",
    "selfCheck",
    "pvEnabled",
    "ac500",
    "ac500IsOnline",
)

VALID_MODE_TYPES = ("ECO", "MAX", "Manual", "Plug Now")
VALID_DELAY_ENDPOINTS = ("delay", "delay2")

_OK_CODES = {"200", "20001"}
_BIGINT_RE = re.compile(r"(^|[\[:,]\s*)(-?\d{16,})(?=\s*[,\]}])")
_SECRET_KEYS = {
    "token",
    "user_token",
    "usertoken",
    "access_token",
    "refreshtoken",
    "refresh_token",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "mqtt_password",
    "mqttpassword",
    "username",
    "user_name",
    "email",
    "phone",
    "mobile",
}


class CloudError(RuntimeError):
    """Base error for cloud API / MQTT failures."""


class CloudApiError(CloudError):
    """HTTP or API-envelope error from the Rheidon cloud."""

    def __init__(self, message: str, *, status: int | None = None, code: Any = None):
        super().__init__(message)
        self.status = status
        self.code = code


class MqttError(CloudError):
    """MQTT / WebSocket protocol error."""


class MqttAuthError(MqttError):
    """Broker rejected the connection (CONNACK non-zero)."""


def _strip_secrets(obj: Any) -> Any:
    """Recursively mask credential fields before writing evidence output."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in _SECRET_KEYS:
                out[k] = "<REDACTED>"
            else:
                out[k] = _strip_secrets(v)
        return out
    if isinstance(obj, list):
        return [_strip_secrets(v) for v in obj]
    return obj


def extract_token(data: Any) -> str | None:
    """Pull the bearer token out of a login response payload."""
    if not isinstance(data, dict):
        return None
    for key in ("token", "user_token", "userToken", "access_token", "accessToken"):
        val = data.get(key)
        if isinstance(val, str) and val:
            return val
    user_info = data.get("userInfo")
    if isinstance(user_info, dict):
        for key in ("user_token", "token", "userToken"):
            val = user_info.get(key)
            if isinstance(val, str) and val:
                return val
    return None


def extract_user_id(data: Any) -> Any:
    """Find the numeric user id used for /user/<id>/notify."""
    if not isinstance(data, dict):
        return None
    for key in ("userId", "user_id", "id"):
        if data.get(key) not in (None, ""):
            return data[key]
    user_info = data.get("userInfo")
    if isinstance(user_info, dict):
        for key in ("id", "userId", "user_id"):
            if user_info.get(key) not in (None, ""):
                return user_info[key]
    return None


def normalize_device_list(data: Any) -> list[dict[str, Any]]:
    """The app expects a JSON array; tolerate common wrapper objects."""
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        for key in ("records", "list", "rows", "data"):
            val = data.get(key)
            if isinstance(val, list):
                return [d for d in val if isinstance(d, dict)]
    return []


def device_keys(dev: dict[str, Any]) -> list[str]:
    keys = []
    for k in ("deviceNo", "devId", "id"):
        v = dev.get(k)
        if v not in (None, ""):
            keys.append(str(v))
    return keys


def find_device(devices: list[dict[str, Any]], selector: str | None) -> dict[str, Any] | None:
    """Match a device by deviceNo, devId, or id; else return the first device."""
    if not devices:
        return None
    if selector is None:
        return devices[0]
    for dev in devices:
        if selector in device_keys(dev):
            return dev
    return None


def mqtt_topics_for_device(device_no: str) -> list[str]:
    return [f"/dev/{suffix}/{device_no}" for suffix in MQTT_DEVICE_TOPIC_SUFFIXES]


def redact_topic(topic: str) -> str:
    """Mask the deviceNo/userId path component of a topic for human-readable output."""
    parts = topic.strip("/").split("/")
    if len(parts) >= 3 and parts[0] == "dev":
        return "/" + "/".join(parts[:-1] + ["<ID>"])
    if len(parts) >= 3 and parts[0] == "user":
        return "/" + "/".join([parts[0], "<ID>"] + parts[2:])
    return topic


def parse_mqtt_payload(raw: bytes | str) -> Any:
    """Parse a broker payload the same way the app does (keep 16+ digit ids as strings)."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    try:
        return json.loads(_BIGINT_RE.sub(r'\1"\2"', text))
    except (json.JSONDecodeError, ValueError):
        return text


# ---------------------------------------------------------------------------
# REST client
# ---------------------------------------------------------------------------


class CloudClient:
    def __init__(
        self,
        base_url: str = API_BASE_URL,
        token: str | None = None,
        timeout: float = 20.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    # -- low level ---------------------------------------------------------
    def request_envelope(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth: bool = True,
    ) -> dict[str, Any]:
        url = self.base_url + path
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)
        body = None
        headers = {
            "Accept": "application/json",
            "Accept-Language": "en",
            "User-Agent": f"rheidon-toolkit/{__version__}",
        }
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        status: int | None = None
        raw = b""
        try:
            with self._open(req, timeout=self.timeout) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read()
            except Exception:  # noqa: BLE001
                raw = b""
            raise CloudApiError(f"HTTP {status} from {path}", status=status) from None
        except urllib.error.URLError as exc:
            raise CloudApiError(f"network error contacting {self.base_url}: {exc.reason}") from None
        except OSError as exc:
            raise CloudApiError(f"network error contacting {self.base_url}: {exc}") from None
        if status != 200:
            raise CloudApiError(f"HTTP {status} from {path}", status=status)
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudApiError(f"invalid JSON from {path}: {exc}") from None
        if not isinstance(envelope, dict):
            envelope = {"code": "200", "data": envelope}
        return envelope

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        env = self.request_envelope(method, path, **kwargs)
        code = env.get("code")
        ok = env.get("success") is True or str(code) in _OK_CODES
        if not ok:
            msg = env.get("msg") or env.get("message") or f"API error code {code}"
            suffix = f" [code {code}]" if code not in (None, "", "200") else ""
            raise CloudApiError(f"{path}: {msg}{suffix}", code=code)
        return env.get("data")

    # -- auth --------------------------------------------------------------
    def login(self, username: str, password: str) -> dict[str, Any]:
        data = self.request(
            "POST",
            PATH_LOGIN,
            json_body={"loginType": "PHONE_EMAIL", "password": password, "userName": username},
            auth=False,
        )
        token = extract_token(data)
        if not token:
            raise CloudApiError("login succeeded but no token was present in the response")
        self.token = token
        return data if isinstance(data, dict) else {}

    # -- read operations ---------------------------------------------------
    def list_devices(self) -> tuple[list[dict[str, Any]], str]:
        last_error: Exception | None = None
        for path in (PATH_LIST2, PATH_LIST):
            try:
                data = self.request("GET", path)
            except CloudApiError as exc:
                last_error = exc
                continue
            devices = normalize_device_list(data)
            if devices or path == PATH_LIST:
                return devices, path
        if last_error:
            raise last_error
        return [], PATH_LIST2

    def device_detail(self, *, device_no: str | None = None, dev_id: str | None = None, bind_id: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if device_no:
            params["deviceNo"] = device_no
        elif bind_id:
            params["id"] = bind_id
        elif dev_id:
            params["devId"] = dev_id
        else:
            raise ValueError("one of device_no, dev_id, or bind_id is required")
        data = self.request("GET", PATH_DETAIL, params=params)
        return data if isinstance(data, dict) else {}

    # -- control operations ------------------------------------------------
    def set_charge_current(self, dev_id: str, amps: int) -> Any:
        return self.request("POST", PATH_SET_CURRENT, json_body={"devId": dev_id, "chargeCurrent": amps})

    def set_charge_mode(self, dev_id: str, mode_type: str) -> Any:
        return self.request("POST", PATH_SET_MODE, json_body={"devId": dev_id, "modeType": mode_type})

    def set_charge_delay(self, dev_id: str, minutes: int, endpoint: str = "delay2") -> Any:
        materialized = 0 if minutes > 0 else 3
        path = PATH_SET_DELAY if endpoint == "delay" else PATH_SET_DELAY2
        return self.request(
            "POST",
            path,
            json_body={"devId": dev_id, "chargingMode": materialized, "chargingYcModeTime": minutes},
        )

    def start_charging(self, dev_id: str) -> Any:
        return self.request("POST", PATH_START, json_body={"devId": dev_id})

    def stop_charging(self, dev_id: str) -> Any:
        return self.request("POST", PATH_STOP, json_body={"devId": dev_id})

    def set_plug_now(self, dev_id: str, enabled: bool) -> Any:
        return self.request("POST", PATH_PLUG_NOW, json_body={"devId": dev_id, "plugNow": 1 if enabled else 0})


# ---------------------------------------------------------------------------
# Minimal WebSocket client (RFC 6455, client-side masked frames)
# ---------------------------------------------------------------------------


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def websocket_accept_value(key: str) -> str:
    digest = hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_frame(payload: bytes, opcode: int = 0x2, *, mask: bool = True, mask_key: bytes | None = None) -> bytes:
    first = 0x80 | (opcode & 0x0F)
    data = payload
    length = len(data)
    if length < 126:
        header = bytes([first, (0x80 if mask else 0) | length])
    elif length < 65536:
        header = bytes([first, (0x80 if mask else 0) | 126]) + struct.pack("!H", length)
    else:
        header = bytes([first, (0x80 if mask else 0) | 127]) + struct.pack("!Q", length)
    if not mask:
        return header + data
    key = mask_key or secrets.token_bytes(4)
    masked = bytes(b ^ key[i % 4] for i, b in enumerate(data))
    return header + key + masked


def decode_ws_frame(buffer: bytes | bytearray) -> tuple[bool, int, bytes, int] | None:
    """Parse one complete frame; return (fin, opcode, payload, consumed) or None."""
    if len(buffer) < 2:
        return None
    b1, b2 = buffer[0], buffer[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    pos = 2
    if length == 126:
        if len(buffer) < pos + 2:
            return None
        length = struct.unpack("!H", bytes(buffer[pos : pos + 2]))[0]
        pos += 2
    elif length == 127:
        if len(buffer) < pos + 8:
            return None
        length = struct.unpack("!Q", bytes(buffer[pos : pos + 8]))[0]
        pos += 8
    mask_key = None
    if masked:
        if len(buffer) < pos + 4:
            return None
        mask_key = bytes(buffer[pos : pos + 4])
        pos += 4
    if len(buffer) < pos + length:
        return None
    payload = bytes(buffer[pos : pos + length])
    if mask_key:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload, pos + length


class WebSocketConnection:
    def __init__(self, sock: socket.socket, initial_data: bytes = b"") -> None:
        self.sock = sock
        self._raw = bytearray(initial_data)
        self._fragments: list[bytes] = []

    def send_frame(self, payload: bytes, opcode: int = 0x2) -> None:
        self.sock.sendall(encode_ws_frame(payload, opcode=opcode, mask=True))

    def send_close(self) -> None:
        try:
            self.send_frame(b"", opcode=0x8)
        except OSError:
            pass

    def recv_message(self, timeout: float | None = None) -> bytes | None:
        """Return a complete binary/text message, or None if the timeout expires.

        Partial frames are preserved in the internal buffer across timeouts.
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            frame = decode_ws_frame(self._raw)
            if frame is not None:
                fin, opcode, payload, consumed = frame
                del self._raw[:consumed]
                if opcode == 0x8:  # close
                    raise MqttError("WebSocket closed by peer")
                if opcode == 0x9:  # ping
                    self.send_frame(payload, opcode=0xA)
                    continue
                if opcode == 0xA:  # pong
                    continue
                if opcode in (0x0, 0x1, 0x2):
                    if opcode != 0x0:
                        self._fragments = []
                    self._fragments.append(payload)
                    if not fin:
                        continue
                    message = b"".join(self._fragments)
                    self._fragments = []
                    return message
                continue
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remaining is not None and remaining <= 0:
                return None
            self.sock.settimeout(remaining if remaining and remaining > 0 else 0.001 if remaining is not None else None)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                continue
            if not chunk:
                raise MqttError("WebSocket connection closed")
            self._raw.extend(chunk)


def connect_websocket(
    host: str = MQTT_HOST,
    port: int = MQTT_PORT,
    path: str = MQTT_PATH,
    *,
    timeout: float = 20.0,
) -> WebSocketConnection:
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=host)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: mqtt\r\n"
            "\r\n"
        )
        sock.sendall(request.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise MqttError("connection closed during WebSocket handshake")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise MqttError("WebSocket handshake response too large")
        header_bytes, _, rest = bytes(buf).partition(b"\r\n\r\n")
        lines = header_bytes.decode("iso-8859-1").split("\r\n")
        status_line = lines[0] if lines else ""
        if " 101 " not in (status_line + " "):
            raise MqttError(f"WebSocket upgrade rejected: {status_line}")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
        expected = websocket_accept_value(key)
        if headers.get("sec-websocket-accept") != expected:
            raise MqttError("invalid Sec-WebSocket-Accept from broker")
        return WebSocketConnection(sock, rest)
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Minimal MQTT 3.1.1 client over the WebSocket connection
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value % 128
        value //= 128
        if value > 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            return bytes(out)


def decode_varint(data: bytes | bytearray, offset: int = 0) -> tuple[int, int] | None:
    multiplier = 1
    value = 0
    pos = offset
    while True:
        if pos >= len(data):
            return None
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) * multiplier
        if not (byte & 0x80):
            return value, pos - offset
        multiplier *= 128
        if multiplier > 128**3:
            raise MqttError("malformed MQTT remaining length")


def mqtt_utf8(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def build_mqtt_packet(packet_type: int, flags: int, body: bytes = b"") -> bytes:
    return bytes([((packet_type & 0x0F) << 4) | (flags & 0x0F)]) + encode_varint(len(body)) + body


def build_mqtt_connect(
    client_id: str,
    *,
    username: str | None = None,
    password: str | None = None,
    keepalive: int = 30,
    clean_session: bool = True,
) -> bytes:
    flags = 0
    if clean_session:
        flags |= 0x02
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    body = mqtt_utf8("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive) + mqtt_utf8(client_id)
    if username is not None:
        body += mqtt_utf8(username)
    if password is not None:
        body += mqtt_utf8(password)
    return build_mqtt_packet(1, 0, body)


def build_mqtt_subscribe(packet_id: int, topics: list[str]) -> bytes:
    body = struct.pack("!H", packet_id)
    for topic in topics:
        body += mqtt_utf8(topic) + bytes([0])  # QoS 0
    return build_mqtt_packet(8, 0x02, body)


def build_mqtt_puback(packet_id: int) -> bytes:
    return build_mqtt_packet(4, 0, struct.pack("!H", packet_id))


def build_mqtt_pingreq() -> bytes:
    return build_mqtt_packet(12, 0, b"")


def build_mqtt_disconnect() -> bytes:
    return build_mqtt_packet(14, 0, b"")


def parse_mqtt_publish(flags: int, body: bytes) -> dict[str, Any]:
    if len(body) < 2:
        raise MqttError("short PUBLISH packet")
    topic_len = struct.unpack("!H", body[:2])[0]
    pos = 2 + topic_len
    if pos > len(body):
        raise MqttError("truncated PUBLISH topic")
    topic = body[2:pos].decode("utf-8", errors="replace")
    qos = (flags >> 1) & 0x03
    retain = bool(flags & 0x01)
    dup = bool(flags & 0x08)
    packet_id = None
    if qos > 0:
        if pos + 2 > len(body):
            raise MqttError("truncated PUBLISH packet id")
        packet_id = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
    return {
        "topic": topic,
        "qos": qos,
        "retain": retain,
        "dup": dup,
        "packet_id": packet_id,
        "payload": body[pos:],
    }


class MqttPacketBuffer:
    """Reassembles MQTT packets that may be split across WebSocket messages."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, data: bytes) -> None:
        self.buf.extend(data)

    def pop(self) -> tuple[int, int, bytes] | None:
        if len(self.buf) < 2:
            return None
        header = self.buf[0]
        decoded = decode_varint(self.buf, 1)
        if decoded is None:
            return None
        length, used = decoded
        start = 1 + used
        if len(self.buf) < start + length:
            return None
        body = bytes(self.buf[start : start + length])
        del self.buf[: start + length]
        return header >> 4, header & 0x0F, body


class MqttWsClient:
    """Small MQTT 3.1.1 client over WebSocket, suitable for observing the feed."""

    def __init__(
        self,
        host: str = MQTT_HOST,
        port: int = MQTT_PORT,
        path: str = MQTT_PATH,
        *,
        username: str | None = None,
        password: str | None = None,
        client_id: str | None = None,
        keepalive: int = 30,
        timeout: float = 20.0,
        ws_factory: Callable[..., WebSocketConnection] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.username = MQTT_SHARED_USERNAME if username is None else username
        self.password = MQTT_SHARED_PASSWORD if password is None else password
        self.client_id = client_id or f"mqttjs_{secrets.token_hex(4)}"
        self.keepalive = keepalive
        self.timeout = timeout
        self._ws_factory = ws_factory or connect_websocket
        self.ws: WebSocketConnection | None = None
        self.connected = False
        self.connack: dict[str, Any] = {}
        self._buffers: dict[str, MqttPacketBuffer] = {}
        self._reader = MqttPacketBuffer()
        self._next_packet_id = 1
        self._last_outbound = 0.0
        self._pending: list[dict[str, Any]] = []
        self._suback_waiter: dict[int, Any] = {}

    def _topic_buffer(self, topic: str) -> MqttPacketBuffer:
        return self._buffers.setdefault(topic, MqttPacketBuffer())

    def connect(self, wait_timeout: float | None = None) -> dict[str, Any]:
        self.ws = self._ws_factory(
            self.host, self.port, self.path, timeout=self.timeout
        )
        connect_packet = build_mqtt_connect(
            self.client_id,
            username=self.username,
            password=self.password,
            keepalive=self.keepalive,
        )
        self.ws.send_frame(connect_packet)
        self._last_outbound = time.monotonic()
        deadline = time.monotonic() + (wait_timeout if wait_timeout is not None else self.timeout)
        while True:
            remaining = max(0.01, deadline - time.monotonic())
            msg = self.ws.recv_message(timeout=remaining)
            if msg is None:
                raise MqttError("timed out waiting for CONNACK")
            self._reader.feed(msg)
            while True:
                packet = self._reader.pop()
                if packet is None:
                    break
                ptype, flags, body = packet
                if ptype == 2:  # CONNACK
                    if len(body) != 2:
                        raise MqttError("invalid CONNACK")
                    session_present = bool(body[0] & 0x01)
                    rc = body[1]
                    self.connack = {"session_present": session_present, "return_code": rc}
                    if rc != 0:
                        raise MqttAuthError(f"broker rejected connection (CONNACK code {rc})")
                    self.connected = True
                    return self.connack
                self._handle_packet(ptype, flags, body)

    def _send_packet(self, packet: bytes) -> None:
        if not self.ws:
            raise MqttError("not connected")
        self.ws.send_frame(packet)
        self._last_outbound = time.monotonic()

    def subscribe(self, topics: list[str], timeout: float = 15.0) -> list[str]:
        topics = list(dict.fromkeys(t for t in topics if t))
        if not topics:
            return []
        packet_id = self._next_packet_id
        self._next_packet_id = (self._next_packet_id % 65535) + 1
        self._send_packet(build_mqtt_subscribe(packet_id, topics))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MqttError("timed out waiting for SUBACK")
            msg = self._wait_message(remaining)
            if msg is None:
                continue
            self._reader.feed(msg)
            while True:
                packet = self._reader.pop()
                if packet is None:
                    break
                ptype, flags, body = packet
                if ptype == 9:  # SUBACK
                    if len(body) < 3:
                        continue
                    pid = struct.unpack("!H", body[:2])[0]
                    if pid != packet_id:
                        self._handle_packet(ptype, flags, body)
                        continue
                    codes = list(body[2:])
                    if any(code == 0x80 for code in codes):
                        raise MqttError("broker rejected one or more topic subscriptions (SUBACK 0x80)")
                    return topics
                self._handle_packet(ptype, flags, body)

    def _wait_message(self, timeout: float) -> bytes | None:
        if not self.ws:
            raise MqttError("not connected")
        remaining = max(0.0, timeout)
        msg = self.ws.recv_message(timeout=remaining)
        now = time.monotonic()
        if self.keepalive > 0 and now - self._last_outbound >= max(1.0, self.keepalive / 2):
            self._send_packet(build_mqtt_pingreq())
        return msg

    def _handle_packet(self, ptype: int, flags: int, body: bytes) -> None:
        if ptype == 3:  # PUBLISH
            pub = parse_mqtt_publish(flags, body)
            if pub["qos"] == 1 and pub["packet_id"] is not None:
                self._send_packet(build_mqtt_puback(pub["packet_id"]))
            elif pub["qos"] == 2 and pub["packet_id"] is not None:
                # Minimal flow: answer PUBREC; broker should not send QoS2 because
                # our subscriptions request QoS 0, but don't leave it hanging.
                self._send_packet(build_mqtt_packet(5, 0, struct.pack("!H", pub["packet_id"])))
            self._pending.append(pub)
        elif ptype == 6:  # PUBREL
            if len(body) >= 2:
                self._send_packet(build_mqtt_packet(7, 0, body[:2]))
        elif ptype == 13:  # PINGRESP
            pass

    def poll(self, timeout: float = 0.5) -> list[dict[str, Any]]:
        """Read at most one WS message and return newly completed PUBLISH packets."""
        if not self.ws:
            raise MqttError("not connected")
        msg = self._wait_message(timeout)
        if msg is not None:
            self._reader.feed(msg)
            while True:
                packet = self._reader.pop()
                if packet is None:
                    break
                ptype, flags, body = packet
                self._handle_packet(ptype, flags, body)
        out = self._pending
        self._pending = []
        return out

    def listen(
        self,
        duration: float,
        topic_buffers: list[str] | None = None,
        on_message: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Collect PUBLISH messages for `duration` seconds."""
        started = time.monotonic()
        deadline = started + max(0.0, duration)
        messages: list[dict[str, Any]] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            chunk = self.poll(timeout=min(0.5, remaining))
            for pub in chunk:
                payload = parse_mqtt_payload(pub["payload"])
                record = {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "topic": pub["topic"],
                    "qos": pub["qos"],
                    "retain": pub["retain"],
                    "payload": payload,
                }
                messages.append(record)
                if on_message:
                    on_message(pub["topic"], record)
        return messages

    def close(self) -> None:
        if self.ws:
            try:
                self._send_packet(build_mqtt_disconnect())
            except Exception:  # noqa: BLE001
                pass
            try:
                self.ws.send_close()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.ws.sock.close()
            except Exception:  # noqa: BLE001
                pass
        self.ws = None
        self.connected = False


def capture_mqtt(
    device_nos: list[str],
    *,
    duration: float = 15.0,
    user_id: Any = None,
    topics: list[str] | None = None,
    host: str = MQTT_HOST,
    port: int = MQTT_PORT,
    path: str = MQTT_PATH,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 20.0,
    client_factory: Callable[..., MqttWsClient] | None = None,
) -> dict[str, Any]:
    """Connect to the broker, subscribe, and capture messages for `duration` seconds.

    Network/protocol failures are retried with a short backoff until `duration`
    elapses.  Broker authentication failures are not retried.  Messages received
    before a drop are kept.
    """
    result: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "url": f"wss://{host}:{port}{path}",
        "connected": False,
        "connack": None,
        "subscribed": [],
        "messages": [],
        "attempts": 0,
        "reconnects": 0,
        "error": None,
    }
    topic_list: list[str] = []
    if topics:
        topic_list.extend(topics)
    else:
        for dev_no in device_nos:
            if dev_no:
                topic_list.extend(mqtt_topics_for_device(dev_no))
        if user_id not in (None, ""):
            topic_list.append(f"/user/{user_id}/notify")
    topic_list = list(dict.fromkeys(topic_list))
    result["subscribed"] = topic_list
    if not topic_list:
        result["error"] = "no topics to subscribe to (pass --device-no or --topics)"
        return result

    factory = client_factory or MqttWsClient
    deadline = time.monotonic() + max(0.0, duration)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        result["attempts"] += 1
        client = factory(host, port, path, username=username, password=password, timeout=timeout)

        def collect(topic: str, record: dict[str, Any]) -> None:
            result["messages"].append(record)

        failure: str | None = None
        try:
            result["connack"] = client.connect()
            result["connected"] = True
            client.subscribe(topic_list)
            result["error"] = None
            client.listen(remaining, on_message=collect)
            # listen() returned normally, so the capture window elapsed.
            break
        except MqttAuthError as exc:
            failure = str(exc)
            result["error"] = failure
            break
        except (MqttError, OSError) as exc:
            failure = str(exc) or type(exc).__name__
            result["error"] = failure
        except Exception as exc:  # noqa: BLE001
            failure = f"{type(exc).__name__}: {exc}"
            result["error"] = failure
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(1.0, remaining))
    result["reconnects"] = max(0, result["attempts"] - 1)
    return result


# ---------------------------------------------------------------------------
# High-level probe / control orchestration
# ---------------------------------------------------------------------------


def _auth_from_args(args: Any) -> tuple[str | None, str | None, str | None]:
    username = getattr(args, "username", None) or os.environ.get("RHEIDON_USERNAME")
    password = getattr(args, "password", None) or os.environ.get("RHEIDON_PASSWORD")
    token = getattr(args, "token", None) or os.environ.get("RHEIDON_TOKEN")
    return username, password, token


def open_client(args: Any) -> tuple[CloudClient, dict[str, Any]]:
    """Authenticate (or reuse a token) and return client + sanitized auth info."""
    username, password, token = _auth_from_args(args)
    base_url = getattr(args, "api_base", None) or API_BASE_URL
    client = CloudClient(base_url=base_url, token=token or None, timeout=getattr(args, "timeout", 20.0))
    info: dict[str, Any] = {"method": "token" if (token and not (username and password)) else "login"}
    if username and password:
        data = client.login(username, password)
        info["login_user_id"] = extract_user_id(data)
        info["login_response"] = _strip_secrets(data)
        info["login_keys"] = sorted(data.keys()) if isinstance(data, dict) else []
    elif token:
        info["token_present"] = True
    else:
        raise CloudError("cloud credentials required: set --username/--password or --token (or RHEIDON_USERNAME/RHEIDON_PASSWORD/RHEIDON_TOKEN)")
    if not client.token:
        raise CloudError("authentication did not yield a bearer token")
    info["user_id"] = extract_user_id(info.get("login_response") or {}) or info.get("login_user_id")
    return client, info


def probe_cloud(
    args: Any,
    *,
    client_factory: Callable[..., CloudClient] | None = None,
    mqtt_capture: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    username, password, token = _auth_from_args(args)
    base_url = getattr(args, "api_base", None) or API_BASE_URL
    factory = client_factory or CloudClient
    client = factory(
        base_url=base_url,
        token=token or None,
        timeout=getattr(args, "timeout", 20.0),
    )
    report: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "api_base": base_url,
        "auth": {"method": "token" if (token and not (username and password)) else "login"},
        "list_endpoint": None,
        "devices": [],
        "device_details": [],
        "mqtt": None,
        "errors": [],
    }
    if username and password:
        try:
            data = client.login(username, password)
            report["auth"]["user_id"] = extract_user_id(data)
            report["auth"]["login_keys"] = sorted(data.keys()) if isinstance(data, dict) else []
            report["auth"]["login_response"] = _strip_secrets(data)
        except CloudError as exc:
            report["errors"].append(f"login: {exc}")
            return report
    elif token:
        report["auth"]["token_present"] = True
    else:
        report["errors"].append("no credentials supplied (use --username/--password or --token)")
        return report

    devices: list[dict[str, Any]] = []
    try:
        devices, endpoint = client.list_devices()
        report["list_endpoint"] = endpoint
        report["devices"] = _strip_secrets(devices)
    except CloudError as exc:
        report["errors"].append(f"device list: {exc}")

    selector = getattr(args, "device_no", None)
    selected = find_device(devices, selector)
    if selector and selected is None:
        report["errors"].append(f"requested device {selector!r} not found in device list")
    targets = [selected] if selected else devices
    if selector and selected is None:
        targets = []
    mqtt_dev_nos: list[str] = []
    for dev in targets:
        if not dev:
            continue
        device_no = str(dev.get("deviceNo") or "") or None
        dev_id = str(dev.get("devId") or "") or None
        bind_id = str(dev.get("id") or "") or None
        label = device_no or dev_id or bind_id or "unknown"
        try:
            detail = client.device_detail(device_no=device_no, dev_id=dev_id, bind_id=bind_id)
            report["device_details"].append({"label": label, "detail": _strip_secrets(detail)})
            if str(detail.get("deviceNo") or ""):
                mqtt_dev_nos.append(str(detail["deviceNo"]))
            elif device_no:
                mqtt_dev_nos.append(device_no)
        except (CloudError, ValueError) as exc:
            report["errors"].append(f"detail {label}: {exc}")
        if device_no:
            mqtt_dev_nos.append(device_no)

    duration = float(getattr(args, "mqtt_duration", 0.0) or 0.0)
    if duration > 0 and not getattr(args, "no_mqtt", False):
        user_id = report["auth"].get("user_id")
        mqtt_device_nos = list(dict.fromkeys(d for d in mqtt_dev_nos if d))
        user_topic = getattr(args, "user_id", None)
        if user_topic in (None, ""):
            user_topic = user_id
        extra_topics = getattr(args, "topic", None) or []
        topics: list[str] | None = None
        if extra_topics:
            topics = []
            for dev_no in mqtt_device_nos:
                topics.extend(mqtt_topics_for_device(dev_no))
            if user_topic not in (None, ""):
                topics.append(f"/user/{user_topic}/notify")
            topics.extend(extra_topics)
        capture = mqtt_capture or capture_mqtt
        report["mqtt"] = capture(
            mqtt_device_nos,
            duration=duration,
            user_id=user_topic,
            topics=topics,
            host=getattr(args, "mqtt_host", None) or MQTT_HOST,
            port=getattr(args, "mqtt_port", None) or MQTT_PORT,
            path=getattr(args, "mqtt_path", None) or MQTT_PATH,
            username=getattr(args, "mqtt_username", None),
            password=getattr(args, "mqtt_password", None),
        )
        if report["mqtt"].get("error"):
            report["errors"].append(f"mqtt: {report['mqtt']['error']}")
    report["devices"] = _strip_secrets(report["devices"])
    return report


def render_cloud_probe_markdown(report: dict[str, Any]) -> str:
    lines = ["# Rheidon cloud probe", ""]
    lines.append(f"- Timestamp (UTC): `{report.get('timestamp_utc')}`")
    lines.append(f"- API base: `{report.get('api_base')}`")
    auth = report.get("auth", {})
    lines.append(f"- Auth method: `{auth.get('method')}`")
    if auth.get("user_id") not in (None, ""):
        lines.append(f"- User id: `{auth.get('user_id')}`")
    lines.append(f"- Device list endpoint: `{report.get('list_endpoint')}`")
    lines.append("")
    lines.append("## Devices")
    devices = report.get("devices", [])
    if not devices:
        lines.append("- (none)")
    for dev in devices:
        model = dev.get("deviceModel")
        dev_name = dev.get("devName")
        online = dev.get("online")
        status = dev.get("status")
        lines.append(
            f"- `{dev.get('deviceNo')}` name={dev_name!r} model={model!r} "
            f"online={online} status={status} devId={dev.get('devId')} id={dev.get('id')}"
        )
    lines.append("")
    lines.append("## Device details")
    details = report.get("device_details", [])
    if not details:
        lines.append("- (none)")
    for item in details:
        label = item.get("label")
        detail = item.get("detail") or {}
        interesting = {
            k: detail.get(k)
            for k in (
                "deviceNo",
                "devId",
                "deviceModel",
                "online",
                "status",
                "electricity",
                "electricQuantity",
                "power",
                "powerP2",
                "powerP3",
                "voltage",
                "voltageP2",
                "voltageP3",
                "chargeCurrent",
                "maxCurrent",
                "modeType",
                "chargingMode",
                "chargingYcModeStatus",
                "chargingYcModeTime",
                "plugNow",
                "progress",
                "errCode",
                "workPhase",
                "chargeStartTime",
            )
            if k in detail
        }
        lines.append(f"### `{label}`")
        lines.append("```json")
        lines.append(json.dumps(interesting if interesting else detail, indent=2, ensure_ascii=False))
        lines.append("```")
        all_keys = sorted(detail.keys())
        if all_keys:
            lines.append(f"- all keys: {', '.join(all_keys)}")
    lines.append("")
    lines.append("## MQTT")
    mqtt = report.get("mqtt")
    if not mqtt:
        lines.append("- not tested (pass `--mqtt-duration N`)")
    else:
        lines.append(f"- URL: `{mqtt.get('url')}`")
        lines.append(f"- Connected: {mqtt.get('connected')} connack={mqtt.get('connack')}")
        lines.append(f"- Error: {mqtt.get('error')}")
        lines.append(f"- Messages captured: {len(mqtt.get('messages', []))}")
        for msg in mqtt.get("messages", [])[:50]:
            payload = json.dumps(msg.get("payload"), ensure_ascii=False)
            lines.append(f"  - `{msg.get('ts')}` `{redact_topic(msg.get('topic', ''))}` `{payload[:500]}`")
    if report.get("errors"):
        lines.append("")
        lines.append("## Errors")
        for err in report["errors"]:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def render_mqtt_markdown(capture: dict[str, Any]) -> str:
    lines = ["# Rheidon cloud MQTT capture", ""]
    lines.append(f"- Timestamp (UTC): `{capture.get('timestamp_utc')}`")
    lines.append(f"- URL: `{capture.get('url')}`")
    lines.append(f"- Connected: {capture.get('connected')} connack={capture.get('connack')}")
    lines.append(f"- Error: `{capture.get('error')}`")
    lines.append(f"- Subscribed topics: {len(capture.get('subscribed', []))}")
    for topic in capture.get("subscribed", []):
        lines.append(f"  - `{redact_topic(topic)}`")
    lines.append("")
    lines.append(f"## Messages ({len(capture.get('messages', []))})")
    for msg in capture.get("messages", []):
        payload = json.dumps(msg.get("payload"), ensure_ascii=False)
        lines.append(f"- `{msg.get('ts')}` `{redact_topic(msg.get('topic', ''))}` `{payload[:1000]}`")
    lines.append("")
    return "\n".join(lines)


def render_cloud_control_markdown(result: dict[str, Any]) -> str:
    lines = ["# Rheidon cloud control", ""]
    lines.append(f"- Timestamp (UTC): `{result.get('timestamp_utc')}`")
    dev = result.get("device", {})
    lines.append(f"- Device: deviceNo=`{dev.get('device_no')}` devId=`{dev.get('dev_id')}`")
    lines.append(f"- Auth: `{result.get('auth', {}).get('method')}`")
    lines.append("")
    lines.append("## Requests")
    for req in result.get("requests", []):
        if req.get("ok"):
            lines.append(
                f"- `{req.get('action')}` ok: `{json.dumps(req.get('response'), ensure_ascii=False)[:500]}`"
            )
        else:
            lines.append(f"- `{req.get('action')}` failed: {req.get('error')}")
    lines.append("")
    for label, key in (("Before", "detail_before"), ("After", "detail_after")):
        detail = result.get(key)
        if not isinstance(detail, dict):
            continue
        interesting = {
            k: detail.get(k)
            for k in (
                "deviceNo",
                "deviceModel",
                "online",
                "status",
                "chargeCurrent",
                "modeType",
                "chargingMode",
                "chargingYcModeStatus",
                "chargingYcModeTime",
                "plugNow",
                "power",
                "electricity",
                "progress",
            )
            if k in detail
        }
        lines.append(f"## {label}")
        lines.append("```json")
        lines.append(json.dumps(interesting if interesting else detail, indent=2, ensure_ascii=False))
        lines.append("```")
        lines.append("")
    if result.get("errors"):
        lines.append("## Errors")
        for err in result["errors"]:
            lines.append(f"- {err}")
        lines.append("")
    return "\n".join(lines)

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rheidon import cloud
from rheidon.cli import build_parser, cmd_cloud_control, cmd_cloud_mqtt, cmd_cloud_probe
from rheidon.evidence import pack_evidence, redact_obj, redact_text


class FakeResponse:
    def __init__(self, payload, status=200):
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self):
        return self._raw

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeWs:
    def __init__(self, incoming=None):
        self.sent = []
        self.incoming = list(incoming or [])
        self.closed = False
        self.sock = SimpleNamespace(close=lambda: setattr(self, "closed", True))

    def send_frame(self, payload, opcode=0x2):
        self.sent.append((opcode, payload))

    def send_close(self):
        self.sent.append((0x8, b""))

    def recv_message(self, timeout=None):
        if self.incoming:
            return self.incoming.pop(0)
        return None


def mqtt_packet(ptype, flags, body):
    return cloud.build_mqtt_packet(ptype, flags, body)


class TestMqttHelpers(unittest.TestCase):
    def test_parse_payload_preserves_long_ids(self):
        payload = b'{"deviceNo":123456789012345678,"nested":{"x":-12345678901234567},"small":42}'
        parsed = cloud.parse_mqtt_payload(payload)
        self.assertEqual(parsed["deviceNo"], "123456789012345678")
        self.assertEqual(parsed["nested"]["x"], "-12345678901234567")
        self.assertEqual(parsed["small"], 42)

    def test_topics_and_redaction(self):
        topics = cloud.mqtt_topics_for_device("ABCD1234")
        self.assertIn("/dev/meter/ABCD1234", topics)
        self.assertIn("/dev/app/ABCD1234", topics)
        self.assertEqual(cloud.redact_topic("/dev/meter/ABCD1234"), "/dev/meter/<ID>")
        self.assertEqual(cloud.redact_topic("/user/12345/notify"), "/user/<ID>/notify")

    def test_varint_roundtrip(self):
        for value in (0, 127, 128, 16383, 16384, 2097151):
            encoded = cloud.encode_varint(value)
            decoded = cloud.decode_varint(encoded)
            self.assertEqual(decoded, (value, len(encoded)))

    def test_websocket_frame_encode_decode(self):
        frame = cloud.encode_ws_frame(b"hello", opcode=0x2, mask=True)
        parsed = cloud.decode_ws_frame(bytearray(frame))
        self.assertIsNotNone(parsed)
        fin, opcode, payload, consumed = parsed
        self.assertTrue(fin)
        self.assertEqual(opcode, 0x2)
        self.assertEqual(payload, b"hello")
        self.assertEqual(consumed, len(frame))
        # incomplete frame returns None
        self.assertIsNone(cloud.decode_ws_frame(bytearray(frame[:-1])))

    def test_unmasked_frame_from_server(self):
        frame = cloud.encode_ws_frame(b"x" * 300, opcode=0x2, mask=False)
        fin, opcode, payload, consumed = cloud.decode_ws_frame(bytearray(frame))
        self.assertTrue(fin)
        self.assertEqual(payload, b"x" * 300)
        self.assertEqual(consumed, len(frame))

    def test_manual_websocket_connection_handles_ping_and_fragments(self):
        ping = cloud.encode_ws_frame(b"hi", opcode=0x9, mask=False)
        # Build two fragments manually: opcode binary FIN=0, then continuation FIN=1.
        b1 = bytes([0x02, 3]) + b"hel"
        b2 = bytes([0x80, 2]) + b"lo"
        raw = ping + b1 + b2
        sent = []

        class Sock:
            def __init__(self):
                self.chunks = [raw]

            def settimeout(self, t):
                pass

            def recv(self, n):
                if self.chunks:
                    return self.chunks.pop(0)
                raise AssertionError("unexpected read")

            def sendall(self, data):
                sent.append(data)

            def close(self):
                pass

        ws = cloud.WebSocketConnection(Sock())
        self.assertEqual(ws.recv_message(timeout=1.0), b"hello")
        self.assertEqual(sent[0][0], 0x8A)  # pong FIN + opcode 0xA

    def test_mqtt_packet_buffer_split(self):
        pkt = mqtt_packet(3, 0, cloud.mqtt_utf8("/dev/app/ABCD") + b'{"x":1}')
        buf = cloud.MqttPacketBuffer()
        buf.feed(pkt[:3])
        self.assertIsNone(buf.pop())
        buf.feed(pkt[3:])
        ptype, flags, body = buf.pop()
        self.assertEqual(ptype, 3)
        pub = cloud.parse_mqtt_publish(flags, body)
        self.assertEqual(pub["topic"], "/dev/app/ABCD")
        self.assertEqual(pub["payload"], b'{"x":1}')

    def test_connect_and_subscribe_packets(self):
        connect = cloud.build_mqtt_connect("mqttjs_abc", username="u", password="p", keepalive=30)
        self.assertEqual(connect[0], 0x10)
        self.assertIn(b"MQTT", connect)
        self.assertIn(b"mqttjs_abc", connect)
        self.assertIn(b"u", connect)
        sub = cloud.build_mqtt_subscribe(7, ["/dev/app/ABCD"])
        self.assertEqual(sub[0], 0x82)
        self.assertEqual(sub[2:4], b"\x00\x07")


class TestMqttWsClient(unittest.TestCase):
    def test_connect_subscribe_poll(self):
        connack = mqtt_packet(2, 0, b"\x00\x00")
        suback = mqtt_packet(9, 0, b"\x00\x01\x00")
        publish = mqtt_packet(3, 0, cloud.mqtt_utf8("/dev/meter/ABCD1234") + b'{"deviceNo":"ABCD1234","power":1.2}')
        ws = FakeWs([connack, suback, publish])
        client = cloud.MqttWsClient(ws_factory=lambda *a, **k: ws, keepalive=0)
        self.assertTrue(client.connect()["return_code"] == 0)
        self.assertEqual(client.subscribe(["/dev/meter/ABCD1234"]), ["/dev/meter/ABCD1234"])
        msgs = client.poll(timeout=0.1)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["topic"], "/dev/meter/ABCD1234")
        self.assertEqual(cloud.parse_mqtt_payload(msgs[0]["payload"])["power"], 1.2)
        # CONNECT + SUBSCRIBE sent, subscribe uses packet id 1
        self.assertEqual(ws.sent[0][1][0] >> 4, 1)
        self.assertEqual(ws.sent[1][1][0] >> 4, 8)

    def test_connect_bad_credentials(self):
        ws = FakeWs([mqtt_packet(2, 0, b"\x00\x05")])
        client = cloud.MqttWsClient(ws_factory=lambda *a, **k: ws)
        with self.assertRaises(cloud.MqttAuthError):
            client.connect()

    def test_qos1_publish_sends_puback(self):
        ws = FakeWs([mqtt_packet(2, 0, b"\x00\x00"), mqtt_packet(3, 2, cloud.mqtt_utf8("/t") + b"\x00\x09{}")])
        client = cloud.MqttWsClient(ws_factory=lambda *a, **k: ws, keepalive=0)
        client.connect()
        msgs = client.poll(timeout=0.1)
        self.assertEqual(msgs[0]["qos"], 1)
        self.assertEqual(ws.sent[-1][1][0] >> 4, 4)  # PUBACK


class TestCloudRest(unittest.TestCase):
    def make_client(self, payloads, token=None):
        calls = []

        def opener(req, timeout=None):
            calls.append(req)
            return FakeResponse(payloads.pop(0))

        client = cloud.CloudClient(token=token, opener=opener)
        return client, calls

    def test_login_sets_token_and_sends_expected_body(self):
        client, calls = self.make_client(
            [{"code": "200", "data": {"token": "tok123", "userInfo": {"id": 99}}}]
        )
        data = client.login("user@example.com", "secret")
        self.assertEqual(client.token, "tok123")
        self.assertEqual(cloud.extract_user_id(data), 99)
        req = calls[0]
        self.assertEqual(req.full_url, "https://api.rheidon-tech.com/app-api/user/login")
        self.assertEqual(req.get_method(), "POST")
        sent = json.loads(req.data.decode())
        self.assertEqual(sent["loginType"], "PHONE_EMAIL")
        self.assertEqual(sent["userName"], "user@example.com")
        self.assertEqual(sent["password"], "secret")

    def test_bearer_header_and_device_list_fallback(self):
        payloads = [
            {"code": "500", "msg": "list2 unavailable"},
            {"success": True, "data": [{"deviceNo": "ABCD1234", "devId": "d1"}]},
        ]
        client, calls = self.make_client(payloads, token="tok123")
        devices, endpoint = client.list_devices()
        self.assertEqual(endpoint, cloud.PATH_LIST)
        self.assertEqual(devices[0]["deviceNo"], "ABCD1234")
        self.assertEqual(calls[0].get_header("Authorization"), "Bearer tok123")

    def test_api_error_raised(self):
        client, _ = self.make_client([{"code": "A0002", "msg": "device offline"}])
        with self.assertRaises(cloud.CloudApiError) as cm:
            client.start_charging("d1")
        self.assertIn("device offline", str(cm.exception))

    def test_control_payloads(self):
        client, calls = self.make_client(
            [{"code": "200", "data": {}} for _ in range(6)]
        )
        client.set_charge_current("d1", 10)
        client.set_charge_mode("d1", "ECO")
        client.set_charge_delay("d1", 30)
        client.start_charging("d1")
        client.stop_charging("d1")
        client.set_plug_now("d1", True)
        bodies = [json.loads(c.data.decode()) for c in calls]
        self.assertEqual(bodies[0], {"devId": "d1", "chargeCurrent": 10})
        self.assertEqual(bodies[1], {"devId": "d1", "modeType": "ECO"})
        self.assertEqual(bodies[2], {"devId": "d1", "chargingMode": 0, "chargingYcModeTime": 30})
        self.assertEqual(bodies[3], {"devId": "d1"})
        self.assertEqual(bodies[4], {"devId": "d1"})
        self.assertEqual(bodies[5], {"devId": "d1", "plugNow": 1})
        self.assertIn("/set/charge/delay2", calls[2].full_url)


class TestCloudProbe(unittest.TestCase):
    def test_probe_strips_token_and_captures_mqtt(self):
        class FakeClient:
            def __init__(self, **kwargs):
                self.token = kwargs.get("token")
                self.calls = []

            def login(self, username, password):
                self.token = "secret-token"
                return {"token": "secret-token", "userInfo": {"id": 7, "email": "a@b.c"}}

            def list_devices(self):
                return ([{"deviceNo": "ABCD1234", "devId": "dev1", "id": 5, "deviceModel": "WB500-11K"}], cloud.PATH_LIST2)

            def device_detail(self, **kwargs):
                self.calls.append(kwargs)
                return {"deviceNo": "ABCD1234", "devId": "dev1", "modeType": "Manual", "status": 2}

        captured = {}

        def fake_mqtt(device_nos, **kwargs):
            captured["device_nos"] = device_nos
            captured["kwargs"] = kwargs
            return {"connected": True, "connack": {"return_code": 0}, "subscribed": ["/dev/app/ABCD1234"],
                    "messages": [{"ts": "t", "topic": "/dev/meter/ABCD1234", "payload": {"deviceNo": "ABCD1234"}}],
                    "error": None, "url": "wss://mqtt.rheidon-tech.com/mqtt"}

        args = SimpleNamespace(
            username="u", password="p", token=None, api_base=cloud.API_BASE_URL, timeout=5.0,
            device_no=None, mqtt_duration=1.0, no_mqtt=False, topic=["/custom/topic"],
            user_id=None, mqtt_host=None, mqtt_port=None, mqtt_path=None,
            mqtt_username=None, mqtt_password=None,
        )
        report = cloud.probe_cloud(args, client_factory=FakeClient, mqtt_capture=fake_mqtt)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["auth"]["user_id"], 7)
        self.assertEqual(report["auth"]["login_response"]["token"], "<REDACTED>")
        self.assertEqual(report["auth"]["login_response"]["userInfo"]["id"], 7)
        self.assertEqual(report["devices"][0]["deviceNo"], "ABCD1234")
        self.assertEqual(report["device_details"][0]["label"], "ABCD1234")
        self.assertEqual(report["device_details"][0]["detail"]["modeType"], "Manual")
        self.assertEqual(captured["device_nos"], ["ABCD1234"])
        self.assertIn("/custom/topic", captured["kwargs"]["topics"])
        self.assertIn("/user/7/notify", captured["kwargs"]["topics"])
        md = cloud.render_cloud_probe_markdown(report)
        self.assertIn("Messages captured: 1", md)
        self.assertNotIn("secret-token", json.dumps(report))

    def test_probe_without_credentials(self):
        args = SimpleNamespace(
            username=None, password=None, token=None, api_base=cloud.API_BASE_URL, timeout=5.0,
            device_no=None, mqtt_duration=0.0, no_mqtt=True, topic=None, user_id=None,
            mqtt_host=None, mqtt_port=None, mqtt_path=None, mqtt_username=None, mqtt_password=None,
        )
        with mock.patch.dict("os.environ", {}, clear=True):
            report = cloud.probe_cloud(args)
        self.assertTrue(report["errors"])
        self.assertIn("no credentials", report["errors"][0])


class TestCloudCliAndRedaction(unittest.TestCase):
    def test_control_parser_requires_yes(self):
        parser = build_parser()
        args = parser.parse_args(["cloud", "control", "--token", "t", "--dev-id", "d1", "--set-current", "10"])
        self.assertFalse(args.yes)
        with mock.patch("sys.stderr"):
            self.assertEqual(cmd_cloud_control(args), 2)

    def test_control_parser_rejects_out_of_range_current(self):
        parser = build_parser()
        args = parser.parse_args(
            ["cloud", "control", "--token", "t", "--dev-id", "d1", "--set-current", "32", "--yes"]
        )
        with mock.patch("sys.stderr"):
            self.assertEqual(cmd_cloud_control(args), 2)

    def test_cloud_parsers_exist(self):
        parser = build_parser()
        args = parser.parse_args(["cloud", "probe", "--token", "t", "--mqtt-duration", "0"])
        self.assertEqual(args.cloud_command, "probe")
        args = parser.parse_args(["cloud", "mqtt", "--device-no", "ABCD1234", "--duration", "1"])
        self.assertEqual(args.cloud_command, "mqtt")
        args = parser.parse_args(["cloud", "control", "--token", "t", "--dev-id", "d1", "--start", "--yes"])
        self.assertTrue(args.start)

    def test_probe_command_writes_and_redacts_evidence(self):
        report = {
            "timestamp_utc": "t",
            "api_base": cloud.API_BASE_URL,
            "auth": {
                "method": "login",
                "user_id": 7,
                "login_response": {"token": "secret-tok", "userInfo": {"id": 7, "email": "a@b.c"}},
            },
            "list_endpoint": cloud.PATH_LIST2,
            "devices": [{"deviceNo": "ABCD1234", "devId": "dev1", "deviceModel": "WB500-11K"}],
            "device_details": [{"label": "ABCD1234", "detail": {"deviceNo": "ABCD1234", "status": 2}}],
            "mqtt": None,
            "errors": [],
        }
        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cloud-probe"
            args = parser.parse_args(
                ["cloud", "probe", "--token", "t", "--mqtt-duration", "0", "--out", str(out)]
            )
            with mock.patch("rheidon.cli.cloud.probe_cloud", return_value=report), mock.patch(
                "sys.stderr", new_callable=__import__("io").StringIO
            ):
                self.assertEqual(cmd_cloud_probe(args), 0)
            self.assertTrue((out / "cloud-probe.json").exists())
            self.assertTrue((out / "cloud-probe.md").exists())
            self.assertNotIn("ABCD1234", (out / "cloud-probe.md").read_text(encoding="utf-8"))
            zip_path = out.parent / "cloud-probe-redacted.zip"
            self.assertTrue(zip_path.exists())
            import zipfile

            with zipfile.ZipFile(zip_path) as zf:
                text = zf.read("cloud-probe.json").decode()
            self.assertNotIn("secret-tok", text)
            self.assertNotIn("ABCD1234", text)
            self.assertNotIn("dev1", text)
            self.assertNotIn("a@b.c", text)

    def test_cloud_redaction(self):
        obj = {
            "deviceNo": "ABCD1234",
            "devId": "dev-secret",
            "username": "user@example.com",
            "user_token": "tok",
            "userInfo": {"account": "tomi@example.com", "nickName": "tjxx4e"},
            "nested": {"email": "x@y.z", "topic": "/dev/meter/ABCD1234"},
        }
        red = redact_obj(obj, redact_ips=False)
        self.assertEqual(red["deviceNo"], "<REDACTED>")
        self.assertEqual(red["devId"], "<REDACTED>")
        self.assertEqual(red["username"], "<REDACTED>")
        self.assertEqual(red["user_token"], "<REDACTED>")
        self.assertEqual(red["userInfo"]["account"], "<REDACTED>")
        self.assertEqual(red["nested"]["email"], "<REDACTED>")
        self.assertEqual(red["nested"]["topic"], "/dev/meter/<ID>")
        self.assertEqual(redact_text("/user/42/notify"), "/user/<ID>/notify")
        # REST paths must not be mistaken for MQTT user topics
        self.assertEqual(redact_text("/app-api/user/login"), "/app-api/user/login")
        self.assertEqual(
            redact_text("/app-api/user/login: Incorrect account or password"),
            "/app-api/user/login: Incorrect account or password",
        )

    def test_pack_redacts_cloud_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "cloud-probe.json").write_text(
                json.dumps(
                    {
                        "auth": {"login_response": {"token": "tok", "user_token": "tok2"}},
                        "devices": [{"deviceNo": "ABCD1234", "devId": "dev1", "username": "u@example.com"}],
                        "mqtt": {"messages": [{"topic": "/dev/meter/ABCD1234", "payload": {"deviceNo": "ABCD1234"}}]},
                    }
                ),
                encoding="utf-8",
            )
            out = Path(tmp) / "out.zip"
            res = pack_evidence(src, out)
            self.assertEqual(res["errors"], [])
            import zipfile

            with zipfile.ZipFile(out) as zf:
                text = zf.read("cloud-probe.json").decode()
            self.assertNotIn('"tok"', text)
            self.assertNotIn('"tok2"', text)
            self.assertNotIn("ABCD1234", text)
            self.assertNotIn("dev1", text)
            self.assertNotIn("u@example.com", text)


class TestCaptureMqtt(unittest.TestCase):
    def _factory(self, behaviors):
        """Return a client_factory that yields FakeWs-backed MqttWsClient-like objects."""
        idx = {"n": 0}

        class C:
            def __init__(self, *a, **k):
                self.behavior = behaviors[idx["n"]]
                idx["n"] += 1
                self.closed = False

            def connect(self):
                return self.behavior.get("connect", lambda: {"return_code": 0})()

            def subscribe(self, topics):
                return self.behavior.get("subscribe", lambda t: t)(topics)

            def listen(self, duration, on_message=None):
                fn = self.behavior.get("listen")
                return fn(duration, on_message) if fn else []

            def close(self):
                self.closed = True

        return C

    def test_reconnects_after_network_error(self):
        def bad_connect():
            raise OSError("connection refused")

        def good_listen(duration, on_message):
            on_message("/dev/app/ABCD1234", {"ts": "t1", "topic": "/dev/app/ABCD1234", "payload": {"x": 1}})
            return []

        behaviors = [
            {"connect": bad_connect},
            {"connect": lambda: {"return_code": 0}, "listen": good_listen},
        ]
        res = cloud.capture_mqtt(
            ["ABCD1234"], duration=1.5, client_factory=self._factory(behaviors)
        )
        self.assertEqual(res["attempts"], 2)
        self.assertEqual(res["reconnects"], 1)
        self.assertTrue(res["connected"])
        self.assertIsNone(res["error"])
        self.assertEqual(len(res["messages"]), 1)
        self.assertEqual(res["messages"][0]["payload"], {"x": 1})

    def test_auth_error_not_retried(self):
        def bad_connect():
            raise cloud.MqttAuthError("CONNACK code 5")

        behaviors = [{"connect": bad_connect}]
        res = cloud.capture_mqtt(
            ["ABCD1234"], duration=0.2, client_factory=self._factory(behaviors)
        )
        self.assertEqual(res["attempts"], 1)
        self.assertEqual(res["reconnects"], 0)
        self.assertFalse(res["connected"])
        self.assertIn("code 5", res["error"])

    def test_no_topics_returns_error(self):
        res = cloud.capture_mqtt([], duration=1.0)
        self.assertIn("no topics", res["error"])
        self.assertEqual(res["attempts"], 0)

    def test_explicit_topics_override_device_topics(self):
        def listen(duration, on_message):
            return []

        behaviors = [{"connect": lambda: {"return_code": 0}, "listen": listen}]
        res = cloud.capture_mqtt(
            ["ABCD1234"],
            topics=["/custom/topic"],
            duration=0.1,
            client_factory=self._factory(behaviors),
        )
        self.assertEqual(res["subscribed"], ["/custom/topic"])


if __name__ == "__main__":
    unittest.main()

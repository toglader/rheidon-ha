import json
import unittest

from rheidon import a002
from rheidon.evidence import redact_obj, redact_text


def frame_cmd(*payload):
    return a002.with_checksum(payload)


def le16(v):
    return [v & 0xFF, (v >> 8) & 0xFF]


def le32(v):
    return [v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF]


class TestChecksumAndEncoders(unittest.TestCase):
    def test_checksum(self):
        self.assertEqual(a002.checksum([0x01, 0x0A]), 0x0B)
        self.assertEqual(a002.checksum([0xFF, 0xFF]), 0xFE)

    def test_change_current(self):
        self.assertEqual(a002.cmd_change_current(10), bytes.fromhex("01 0A 0B"))

    def test_set_mode(self):
        self.assertEqual(a002.cmd_set_charge_mode(3), bytes.fromhex("02 03 05"))
        self.assertEqual(a002.cmd_set_charge_mode("manual"), bytes.fromhex("02 03 05"))
        self.assertEqual(a002.cmd_set_charge_mode("Plug Now"), bytes.fromhex("02 00 02"))
        self.assertEqual(a002.cmd_set_charge_mode("eco"), bytes.fromhex("02 01 03"))
        self.assertEqual(a002.cmd_set_charge_mode("MAX"), bytes.fromhex("02 02 04"))
        with self.assertRaises(ValueError):
            a002.cmd_set_charge_mode(4)

    def test_set_delay(self):
        self.assertEqual(a002.cmd_set_delay(1, 2, 3), bytes.fromhex("03 01 02 03 09"))
        self.assertEqual(a002.cmd_set_delay(0, 0, 0), bytes.fromhex("03 00 00 00 03"))

    def test_query_firmware(self):
        self.assertEqual(a002.cmd_query_firmware_version(), bytes.fromhex("04 04"))

    def test_sync_time(self):
        cmd = a002.cmd_sync_time(now=1700000000, utc_offset_seconds=7200)
        local = 1700007200
        expected = frame_cmd(0x05, *le32(local))
        self.assertEqual(cmd, expected)
        self.assertEqual(a002.local_epoch(1700000000, 7200), 1700007200)
        self.assertEqual(a002.local_epoch(1700000000, -18000), 1699982000)

    def test_plug_now(self):
        self.assertEqual(a002.cmd_set_plug_now(True), bytes.fromhex("06 01 07"))
        self.assertEqual(a002.cmd_set_plug_now(False), bytes.fromhex("06 00 06"))

    def test_start_stop(self):
        self.assertEqual(a002.cmd_start_charging(16), bytes.fromhex("01 10 00 00 11"))
        self.assertEqual(a002.cmd_stop_charging(), bytes.fromhex("02 02"))

    def test_ack(self):
        self.assertEqual(a002.ack_report(0x1234, 0x92), bytes.fromhex("FF 34 12 92 D7"))

    def test_auth_payload(self):
        self.assertEqual(
            a002.auth_payload(),
            b'{"cmd":"auth","key":"rheidontech"}',
        )
        self.assertEqual(a002.whitelist_query(), b"WL\x03")
        self.assertEqual(a002.whitelist_bind(), b"WL\x01")
        self.assertEqual(a002.whitelist_unbind(), b"WL\x00")

    def test_ready_psk(self):
        self.assertTrue(a002.ready_requires_psk({"status": 0, "message": "Ready", "auth": "psk"}))
        self.assertTrue(a002.ready_requires_psk({"status": 0, "message": "Ready", "proto": 2}))
        self.assertFalse(a002.ready_requires_psk({"status": 0, "message": "Ready", "proto": 1}))
        self.assertFalse(a002.ready_requires_psk({"status": 0, "message": "Ready"}))


class TestParsers(unittest.TestCase):
    def test_telemetry_12(self):
        payload = [0x81, 0x00, *le16(2300), *le16(1600), *le16(3680), *le32(12345)]
        out = a002.parse_telemetry(bytes(payload))
        self.assertEqual(out["type"], "telemetry")
        self.assertEqual(len(out["phases"]), 1)
        self.assertEqual(out["voltage"], 230.0)
        self.assertEqual(out["current"], 16.0)
        self.assertEqual(out["power"], 3.68)
        self.assertEqual(out["kwh"], 12.345)
        self.assertNotIn("voltage2", out)

    def test_telemetry_32_three_phase(self):
        payload = [0x81, 0x00]
        payload += [*le16(2300), *le16(1600), *le16(3680), *le32(12345)]
        payload += [*le16(2310), *le16(100), *le16(231), *le32(1000)]
        payload += [*le16(0), *le16(0), *le16(0), *le32(0)]
        out = a002.parse_telemetry(bytes(payload))
        self.assertEqual(len(out["phases"]), 3)
        self.assertEqual(out["voltage2"], 231.0)
        self.assertEqual(out["current2"], 1.0)
        self.assertEqual(out["power2"], 0.231)
        self.assertEqual(out["kwh2"], 1.0)
        self.assertEqual(out["total_kwh"], 13.345)

    def test_status_report(self):
        payload = [0x92, *le16(1), 0x04, 0x02, *le16(0)]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_status_report(frame)
        self.assertTrue(out["checksum_ok"])
        self.assertEqual(out["seq"], 1)
        self.assertEqual(out["status_name"], "Charging")
        self.assertEqual(out["dev_status"], 2)
        self.assertEqual(out["error_name"], "NoError")

    def test_parameter_report_firmware(self):
        data = list(b"1.2.3")
        payload = [0x95, *le16(7), 1 + len(data), 13, *data]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_parameter_report(frame)
        self.assertTrue(out["checksum_ok"])
        self.assertEqual(out["kind"], "firmware_version")
        self.assertEqual(out["version"], "1.2.3")
        self.assertEqual(out["seq"], 7)

    def test_parameter_report_current(self):
        data = le16(1000)
        payload = [0x95, *le16(2), 1 + len(data), 2, *data]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_parameter_report(frame)
        self.assertEqual(out["kind"], "charge_current")
        self.assertEqual(out["amps"], 10.0)

    def test_parameter_report_records(self):
        rec = [1, *le32(1700000000), *le32(1700003600), *le32(2500)]
        data = [1, *rec]
        payload = [0x95, *le16(9), 1 + len(data), 9, *data]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_parameter_report(frame)
        self.assertTrue(out["checksum_ok"])
        self.assertEqual(out["kind"], "charging_records")
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["records"][0]["energy_wh"], 2500)
        self.assertEqual(out["records"][0]["energy_kwh"], 2.5)

    def test_config_response(self):
        payload = [0x94, 0x06, 0x07, 0x05, 0x00, 0x00]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_config_response(frame)
        self.assertTrue(out["checksum_ok"])
        self.assertTrue(out["success"])
        self.assertEqual(out["cmd"], 5)

    def test_ota_status(self):
        payload = [0xE0, *le16(3), 0x00, 3, 100, 0]
        frame = bytes(payload + [a002.checksum(payload)])
        out = a002.parse_ota_status(frame)
        self.assertTrue(out["checksum_ok"])
        self.assertEqual(out["status_name"], "done")
        self.assertEqual(out["progress"], 100)

    def test_parse_frame_dispatch(self):
        tele = bytes([0x81, 0x00, *le16(2300), *le16(100), *le16(230), *le32(1000)])
        self.assertEqual(a002.parse_frame(tele)["type"], "telemetry")
        self.assertEqual(a002.parse_frame(b"\x99\x01")["type"], "raw")

    def test_json_notification(self):
        obj = a002.decode_json_notification(b'{"status":0,"message":"Ready","auth":"psk"}')
        self.assertEqual(obj["message"], "Ready")
        self.assertIsNone(a002.decode_json_notification(b"\x81\x00\x01"))


class TestRedaction(unittest.TestCase):
    def test_redact_text(self):
        txt = 'address AA:BB:CC:DD:EE:FF name WB500-11K-Plus-1A2B3C4D ssid=HomeNet token=abc123'
        out = redact_text(txt)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", out)
        self.assertIn("WB500-11K-Plus-<DEVICE_NO>", out)
        self.assertNotIn("HomeNet", out)
        self.assertNotIn("abc123", out)

    def test_redact_obj(self):
        obj = {
            "ssid": "HomeNet",
            "deviceNo": "1A2B3C4D",
            "name": "WB500-11K-1A2B3C4D",
            "address": "AA:BB:CC:DD:EE:FF",
            "nested": [{"password": "secret", "ip": "192.168.1.50"}],
        }
        out = redact_obj(obj, redact_ips=True)
        self.assertEqual(out["ssid"], "<REDACTED>")
        self.assertEqual(out["deviceNo"], "<REDACTED>")
        self.assertEqual(out["name"], "WB500-11K-<DEVICE_NO>")
        self.assertEqual(out["address"], "XX:XX:XX:XX:XX:XX")
        self.assertEqual(out["nested"][0]["password"], "<REDACTED>")
        self.assertEqual(out["nested"][0]["ip"], "192.168.1.x")


if __name__ == "__main__":
    unittest.main()

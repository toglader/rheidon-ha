import asyncio
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rheidon import a002, netprobe
from rheidon.ble import RheidonBleSession
from rheidon.cli import build_parser
from rheidon.evidence import pack_evidence


def le16(v):
    return [v & 0xFF, (v >> 8) & 0xFF]


def le32(v):
    return [v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF]


def with_checksum(payload):
    return bytes(list(payload) + [a002.checksum(payload)])


class TestNames(unittest.TestCase):
    def test_allowed_names(self):
        self.assertTrue(a002.is_allowed_name("WB500-11K-Plus-1A2B3C4D"))
        self.assertTrue(a002.is_allowed_name("HC800-1A2B3C4D"))
        self.assertTrue(a002.is_allowed_name("PC100-1A2B3C4D"))
        self.assertTrue(a002.is_allowed_name("PC280-1A2B3C4D"))
        self.assertFalse(a002.is_allowed_name("PC300-1A2B3C4D"))
        self.assertFalse(a002.is_allowed_name(""))
        self.assertFalse(a002.is_allowed_name("Other-1A2B3C4D"))

    def test_split_name(self):
        model, devno = a002.split_ble_name("WB500-11K-Plus-1A2B3C4D")
        self.assertEqual(model, "WB500-11K-Plus")
        self.assertEqual(devno, "1A2B3C4D")
        model, devno = a002.split_ble_name("WB500-11K-1A2B3C4D")
        self.assertEqual(model, "WB500-11K")
        self.assertEqual(devno, "1A2B3C4D")

    def test_norm_uuid(self):
        self.assertEqual(
            a002.norm_uuid("C305"),
            "0000c305-0000-1000-8000-00805f9b34fb",
        )
        self.assertEqual(
            a002.norm_uuid("0000A002-0000-1000-8000-00805F9B34FB"),
            a002.SERVICE_A002,
        )


class TestSessionNotifications(unittest.TestCase):
    def test_status_and_telemetry_events(self):
        session = RheidonBleSession("AA:BB:CC:DD:EE:FF", auto_ack=True, log=lambda m: None)

        status = with_checksum([0x92, *le16(42), 4, 2, *le16(0)])
        session._handle_notification(a002.CHAR_C308_STATUS, status)
        self.assertEqual(session.state["status"]["status_name"], "Charging")
        self.assertEqual(session.state["status"]["seq"], 42)
        # ACK should have been queued (seq, cmd)
        self.assertEqual(session._ack_queue.get_nowait(), (42, 0x92))
        self.assertEqual(session.events[-1]["char"], "C308")
        self.assertEqual(session.events[-1]["decoded"]["checksum_ok"], True)

        tele = bytes([0x81, 0x00, *le16(2300), *le16(1600), *le16(3680), *le32(12345)])
        session._handle_notification(a002.CHAR_C305_REALTIME, tele)
        self.assertEqual(session.state["telemetry"]["power"], 3.68)
        self.assertEqual(session.events[-1]["char"], "C305")

    def test_no_ack_when_disabled(self):
        session = RheidonBleSession("AA:BB:CC:DD:EE:FF", auto_ack=False, log=lambda m: None)
        status = with_checksum([0x92, *le16(1), 4, 0, *le16(0)])
        session._handle_notification(a002.CHAR_C308_STATUS, status)
        self.assertTrue(session._ack_queue.empty())

    def test_ff02_json_handling(self):
        session = RheidonBleSession("AA:BB:CC:DD:EE:FF", auto_ack=False, log=lambda m: None)
        session._handle_notification(
            a002.CHAR_FF02_NOTIFY,
            b'{"status":0,"message":"Ready","auth":"psk"}',
        )
        self.assertEqual(session.events[-1]["decoded"]["type"], "json")
        self.assertEqual(session.events[-1]["decoded"]["payload"]["auth"], "psk")


class TestProbeHelpers(unittest.TestCase):
    def test_local_nets(self):
        ifaces = [
            {
                "name": "wlan0",
                "state": "UP",
                "addresses": [
                    {"family": "inet", "address": "192.168.1.23", "prefixlen": 24},
                    {"family": "inet6", "address": "fe80::1", "prefixlen": 64},
                ],
            },
            {
                "name": "lo",
                "state": "UNKNOWN",
                "addresses": [{"family": "inet", "address": "127.0.0.1", "prefixlen": 8}],
            },
        ]
        nets = netprobe._local_ipv4_networks(ifaces)
        self.assertEqual([str(n) for n in nets], ["192.168.1.0/24"])

    def test_wide_subnet_clamped_to_local_24(self):
        ifaces = [
            {
                "name": "eth0",
                "state": "UP",
                "addresses": [
                    {"family": "inet", "address": "10.20.30.40", "prefixlen": 16},
                ],
            }
        ]
        nets = netprobe._local_ipv4_networks(ifaces)
        self.assertEqual([str(n) for n in nets], ["10.20.30.0/24"])

    def test_host_list_cap(self):
        import ipaddress

        net = ipaddress.ip_network("192.168.1.0/24")
        hosts = netprobe._host_list(net, 10)
        self.assertEqual(len(hosts), 10)
        self.assertEqual(hosts[0], "192.168.1.1")

    def test_mdns_name_roundtrip(self):
        encoded = netprobe._dns_encode_name("_http._tcp.local")
        name, off = netprobe._dns_read_name(encoded, 0)
        self.assertEqual(name, "_http._tcp.local")
        self.assertEqual(off, len(encoded))


class TestCliParser(unittest.TestCase):
    def test_probe_pack_flags(self):
        args = build_parser().parse_args(["probe", "--no-pack", "--redact-ips"])
        self.assertTrue(args.no_pack)
        self.assertTrue(args.redact_ips)
        self.assertFalse(args.scan_ports)
        self.assertIsNone(args.ports)

    def test_probe_port_scan_opt_in(self):
        args = build_parser().parse_args(["probe", "--scan-ports"])
        self.assertTrue(args.scan_ports)
        args = build_parser().parse_args(["probe", "--ports", "80,443"])
        self.assertEqual(args.ports, "80,443")

    def test_ocpp_listen_parser(self):
        args = build_parser().parse_args(["ocpp", "listen", "--port", "9001", "--duration", "60"])
        self.assertEqual(args.ocpp_command, "listen")
        self.assertEqual(args.host, "0.0.0.0")
        self.assertEqual(args.port, 9001)
        self.assertEqual(args.duration, 60.0)
        self.assertFalse(args.yes)
        self.assertEqual(args.connector, 1)

    def test_ble_probe_pack_defaults(self):
        args = build_parser().parse_args(["ble", "probe", "--address", "AA:BB:CC:DD:EE:FF"])
        self.assertFalse(args.no_pack)
        self.assertFalse(args.redact_ips)


class TestEvidencePack(unittest.TestCase):
    def test_pack_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "site"
            src.mkdir()
            (src / "probe.json").write_text(
                json.dumps(
                    {
                        "ssid": "MyHomeWifi",
                        "name": "WB500-11K-Plus-1A2B3C4D",
                        "address": "AA:BB:CC:DD:EE:FF",
                        "idTag": "RFID1234",
                        "note": "token=abc123 password=hunter2 idTag=RFID1234",
                    }
                ),
                encoding="utf-8",
            )
            (src / "log.txt").write_text(
                "connected to WB500-11K-1A2B3C4D at AA:BB:CC:DD:EE:FF idTag=RFID1234",
                encoding="utf-8",
            )
            out = Path(tmp) / "redacted.zip"
            res = pack_evidence(src, out)
            self.assertEqual(res["errors"], [])
            with zipfile.ZipFile(out) as zf:
                names = set(zf.namelist())
                self.assertIn("redaction-manifest.json", names)
                probe = json.loads(zf.read("probe.json"))
                self.assertEqual(probe["ssid"], "<REDACTED>")
                self.assertEqual(probe["address"], "XX:XX:XX:XX:XX:XX")
                self.assertEqual(probe["idTag"], "<REDACTED>")
                self.assertIn("WB500-11K-Plus-<DEVICE_NO>", probe["name"])
                self.assertNotIn("abc123", probe["note"])
                self.assertNotIn("hunter2", probe["note"])
                self.assertNotIn("RFID1234", probe["note"])
                log = zf.read("log.txt").decode("utf-8")
                self.assertNotIn("AA:BB:CC:DD:EE:FF", log)
                self.assertNotIn("RFID1234", log)
                self.assertIn("WB500-11K-<DEVICE_NO>", log)

    def test_pack_redacts_ocpp_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "ocpp-site"
            src.mkdir()
            snapshot = {
                "timestamp_utc": "2026-12-17T12:00:00Z",
                "listen": {"host": "127.0.0.1", "port": 9000},
                "connections": [
                    {
                        "type": "connection",
                        "cp_id": "CP-SECRET-42",
                        "peer": "192.168.1.77:54321",
                        "path": "/ocpp/CP-SECRET-42",
                    }
                ],
                "state": {
                    "charge_points": {
                        "CP-SECRET-42": {
                            "boot": {
                                "chargePointVendor": "Rheidon",
                                "chargePointModel": "WB500-11K-Plus",
                                "chargePointSerialNumber": "SERIAL-SECRET",
                            },
                            "transactions": [
                                {"transactionId": 1001, "idTag": "RFID-SECRET"}
                            ],
                            "commands": [
                                {
                                    "action": "GetConfiguration",
                                    "result": {
                                        "configurationKey": [
                                            {
                                                "key": "ChargePointSerialNumber",
                                                "readonly": True,
                                                "value": "CFG-SECRET",
                                            },
                                            {
                                                "key": "HeartbeatInterval",
                                                "readonly": False,
                                                "value": "30",
                                            },
                                        ]
                                    },
                                }
                            ],
                        }
                    }
                },
                "events": [
                    {
                        "type": "ocpp",
                        "cp_id": "CP-SECRET-42",
                        "direction": "in",
                        "kind": "call",
                        "action": "BootNotification",
                        "payload": {"chargePointSerialNumber": "SERIAL-SECRET"},
                    }
                ],
            }
            (src / "ocpp.json").write_text(
                json.dumps(snapshot, indent=2), encoding="utf-8"
            )
            (src / "ocpp.md").write_text(
                "### Charge point cp=`CP-SECRET-42`\n"
                "  - cp=`CP-SECRET-42` peer=`127.0.0.1:1234` path=`/ocpp/CP-SECRET-42`\n"
                "idTag=RFID-SECRET serial=SERIAL-SECRET {\"cp_id\": \"CP-SECRET-42\", "
                "\"chargePointSerialNumber\": \"SERIAL-SECRET\", \"idTag\": \"RFID-SECRET\"}\n"
                '{"configurationKey": [{"key": "ChargePointSerialNumber", '
                '"readonly": true, "value": "CFG-SECRET"}]}\n',
                encoding="utf-8",
            )
            out = Path(tmp) / "ocpp-redacted.zip"
            res = pack_evidence(src, out)
            self.assertEqual(res["errors"], [])
            with zipfile.ZipFile(out) as zf:
                raw_json = zf.read("ocpp.json").decode("utf-8")
                raw_md = zf.read("ocpp.md").decode("utf-8")
                self.assertNotIn("CP-SECRET-42", raw_json)
                self.assertNotIn("CP-SECRET-42", raw_md)
                self.assertNotIn("SERIAL-SECRET", raw_json)
                self.assertNotIn("SERIAL-SECRET", raw_md)
                self.assertNotIn("RFID-SECRET", raw_json)
                self.assertNotIn("RFID-SECRET", raw_md)
                self.assertNotIn("CFG-SECRET", raw_json)
                self.assertNotIn("CFG-SECRET", raw_md)
                redacted = json.loads(raw_json)
                self.assertIn("<CP_ID_1>", redacted["state"]["charge_points"])
                cp_out = redacted["state"]["charge_points"]["<CP_ID_1>"]
                config_out = cp_out["commands"][0]["result"]["configurationKey"]
                self.assertEqual(config_out[0]["key"], "ChargePointSerialNumber")
                self.assertEqual(config_out[0]["value"], "<REDACTED>")
                self.assertEqual(config_out[1]["key"], "HeartbeatInterval")
                self.assertEqual(config_out[1]["value"], "30")
                self.assertEqual(redacted["connections"][0]["cp_id"], "<REDACTED>")
                self.assertEqual(
                    redacted["connections"][0]["path"], "/ocpp/<CP_ID>"
                )
                self.assertIn("cp=`<CP_ID>`", raw_md)
                self.assertIn("/ocpp/<CP_ID>", raw_md)


if __name__ == "__main__":
    unittest.main()

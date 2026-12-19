import asyncio
import json
import struct
import unittest

from rheidon import ocpp


async def read_server_text(reader: asyncio.StreamReader) -> str:
    head = await asyncio.wait_for(reader.readexactly(2), timeout=3)
    b1, b2 = head[0], head[1]
    if b1 & 0x0F == 0x8:
        raise RuntimeError("server closed websocket")
    assert not (b2 & 0x80), "server frames must be unmasked"
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    payload = await reader.readexactly(length)
    return payload.decode("utf-8")


async def connect_client(
    port: int, path: str = "/ocpp/TESTCP123", protocol: str = "ocpp1.6"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    req = (
        f"GET {path} HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
    )
    if protocol:
        req += f"Sec-WebSocket-Protocol: {protocol}\r\n"
    req += "\r\n"
    writer.write(req.encode())
    await writer.drain()
    raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3)
    return reader, writer, raw.decode()


async def send_call(writer: asyncio.StreamWriter, msg: list) -> None:
    writer.write(ocpp.build_client_text_frame(json.dumps(msg)))
    await writer.drain()


class TestOcppHelpers(unittest.TestCase):
    def test_rfc_accept_example(self):
        self.assertEqual(
            ocpp.ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )

    def test_charge_point_id_from_path(self):
        self.assertEqual(ocpp.charge_point_id_from_path("/ocpp/ABC123"), "ABC123")
        self.assertEqual(ocpp.charge_point_id_from_path("/ABC123/"), "ABC123")
        self.assertEqual(ocpp.charge_point_id_from_path("/"), "unknown")
        self.assertEqual(
            ocpp.charge_point_id_from_path("/ocpp/WB500%2D11K"), "WB500-11K"
        )

    def test_server_frame_encoding(self):
        small = ocpp._build_server_frame(0x1, b"hello")
        self.assertEqual(small[:2], bytes([0x81, 5]))
        big = ocpp._build_server_frame(0x1, b"x" * 300)
        self.assertEqual(big[:4], bytes([0x81, 126]) + struct.pack("!H", 300))


class TestOcppServer(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.logs: list[str] = []
        self.server = ocpp.OcppProbeServer(
            host="127.0.0.1", port=0, log=self.logs.append, command_timeout=1.5
        )
        await self.server.start()
        self.port = self.server.port
        self.writers: list[asyncio.StreamWriter] = []

    async def asyncTearDown(self):
        for w in self.writers:
            try:
                w.close()
                await w.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        await self.server.stop()

    async def _connect(self, path="/ocpp/TESTCP123", protocol="ocpp1.6"):
        reader, writer, raw = await connect_client(self.port, path, protocol)
        self.writers.append(writer)
        return reader, writer, raw

    async def test_handshake_and_boot_flow(self):
        reader, writer, raw = await self._connect(path="/ocpp/CP-001")
        self.assertIn("101 Switching Protocols", raw)
        self.assertIn("Upgrade: websocket", raw)
        self.assertIn("Sec-WebSocket-Protocol: ocpp1.6", raw)

        await send_call(
            writer,
            [
                2,
                "boot-1",
                "BootNotification",
                {
                    "chargePointVendor": "Rheidon",
                    "chargePointModel": "WB500-11K-Plus",
                    "chargePointSerialNumber": "SN123",
                    "firmwareVersion": "1.2.3",
                },
            ],
        )
        reply = json.loads(await read_server_text(reader))
        self.assertEqual(reply[0], 3)
        self.assertEqual(reply[1], "boot-1")
        self.assertEqual(reply[2]["status"], "Accepted")
        self.assertIn("currentTime", reply[2])
        self.assertEqual(reply[2]["interval"], 30)

        await send_call(writer, [2, "hb-1", "Heartbeat", {}])
        hb = json.loads(await read_server_text(reader))
        self.assertEqual(hb[2]["currentTime"] is not None, True)

        await send_call(
            writer,
            [
                2,
                "st-1",
                "StatusNotification",
                {"connectorId": 1, "errorCode": "NoError", "status": "Available"},
            ],
        )
        st = json.loads(await read_server_text(reader))
        self.assertEqual(st, [3, "st-1", {}])

        await send_call(
            writer,
            [
                2,
                "mv-1",
                "MeterValues",
                {
                    "connectorId": 1,
                    "meterValue": [
                        {
                            "timestamp": "2026-12-17T12:00:00Z",
                            "sampledValue": [
                                {
                                    "measurand": "Energy.Active.Import.Register",
                                    "value": "12345",
                                    "unit": "Wh",
                                },
                                {
                                    "measurand": "Power.Active.Import",
                                    "value": "3680",
                                    "unit": "W",
                                },
                            ],
                        }
                    ],
                },
            ],
        )
        mv = json.loads(await read_server_text(reader))
        self.assertEqual(mv, [3, "mv-1", {}])

        await send_call(
            writer,
            [
                2,
                "tx-start",
                "StartTransaction",
                {
                    "connectorId": 1,
                    "idTag": "TAG1",
                    "meterStart": 1000,
                    "timestamp": "2026-12-17T12:00:01Z",
                },
            ],
        )
        tx = json.loads(await read_server_text(reader))
        self.assertEqual(tx[2]["idTagInfo"]["status"], "Accepted")
        txid = tx[2]["transactionId"]
        self.assertEqual(txid, 1001)

        await send_call(
            writer,
            [
                2,
                "tx-stop",
                "StopTransaction",
                {
                    "transactionId": txid,
                    "meterStop": 1500,
                    "timestamp": "2026-12-17T12:10:00Z",
                    "reason": "Local",
                },
            ],
        )
        stop = json.loads(await read_server_text(reader))
        self.assertEqual(stop[2]["idTagInfo"]["status"], "Accepted")

        await send_call(writer, [2, "unk-1", "VendorCustom", {"x": 1}])
        unknown = json.loads(await read_server_text(reader))
        self.assertEqual(unknown[0], 4)
        self.assertEqual(unknown[1], "unk-1")
        self.assertEqual(unknown[2], "NotImplemented")

        # Non-JSON frame is logged, does not break the connection.
        writer.write(ocpp.build_client_text_frame("not json"))
        await writer.drain()
        await send_call(writer, [2, "hb-2", "Heartbeat", {}])
        hb2 = json.loads(await read_server_text(reader))
        self.assertEqual(hb2[1], "hb-2")

        # Close frame is echoed by the server and the session ends cleanly.
        writer.write(b"\x88\x82\x00\x00\x00\x00\x03\xe8")
        await writer.drain()
        close_head = await asyncio.wait_for(reader.readexactly(2), timeout=2)
        self.assertEqual(close_head[0] & 0x0F, 0x8)
        await asyncio.sleep(0.05)

        snap = self.server.snapshot()
        self.assertEqual(snap["connections"][0]["cp_id"], "CP-001")
        cp = snap["state"]["charge_points"]["CP-001"]
        self.assertEqual(cp["boot"]["chargePointModel"], "WB500-11K-Plus")
        self.assertEqual(cp["statuses"]["1"]["status"], "Available")
        self.assertEqual(cp["last_meter_values"]["connectorId"], 1)
        self.assertEqual(len(cp["transactions"]), 2)
        self.assertEqual(cp["transactions"][0]["transactionId"], 1001)
        md = ocpp.render_markdown(snap)
        self.assertIn("WB500-11K-Plus", md)
        self.assertIn("MeterValues", md)
        self.assertIn("VendorCustom", md)

    async def test_after_boot_commands(self):
        self.server.get_config = ["ChargePointSerialNumber", "HeartbeatInterval"]
        self.server.set_current = 6
        self.server.remote_start = "REMOTE1"

        reader, writer, raw = await self._connect(path="/ocpp/CP-CMD")
        self.assertIn("101", raw)
        await send_call(
            writer,
            [
                2,
                "boot-2",
                "BootNotification",
                {"chargePointVendor": "Rheidon", "chargePointModel": "WB500-11K-D"},
            ],
        )
        boot = json.loads(await read_server_text(reader))
        self.assertEqual(boot[2]["status"], "Accepted")

        cmd1 = json.loads(await read_server_text(reader))
        self.assertEqual(cmd1[0], 2)
        self.assertEqual(cmd1[2], "GetConfiguration")
        self.assertEqual(cmd1[3]["key"], ["ChargePointSerialNumber", "HeartbeatInterval"])
        await send_call(
            writer,
            [
                3,
                cmd1[1],
                {
                    "configurationKey": [
                        {"key": "ChargePointSerialNumber", "readonly": True, "value": "SN-CMD"}
                    ],
                    "unknownKey": ["HeartbeatInterval"],
                },
            ],
        )

        cmd2 = json.loads(await read_server_text(reader))
        self.assertEqual(cmd2[2], "SetChargingProfile")
        self.assertEqual(cmd2[3]["connectorId"], 1)
        profile = cmd2[3]["csChargingProfiles"]
        self.assertEqual(profile["chargingProfilePurpose"], "TxDefaultProfile")
        self.assertEqual(
            profile["chargingSchedule"]["chargingSchedulePeriod"][0]["limit"], 6.0
        )
        await send_call(writer, [3, cmd2[1], {"status": "Accepted"}])

        cmd3 = json.loads(await read_server_text(reader))
        self.assertEqual(cmd3[2], "RemoteStartTransaction")
        self.assertEqual(cmd3[3], {"connectorId": 1, "idTag": "REMOTE1"})
        await send_call(writer, [3, cmd3[1], {"status": "Accepted"}])

        # Let the server process the final CALLRESULT.
        await asyncio.sleep(0.1)
        cp = self.server.snapshot()["state"]["charge_points"]["CP-CMD"]
        actions = [c["action"] for c in cp["commands"]]
        self.assertEqual(
            actions,
            ["GetConfiguration", "SetChargingProfile", "RemoteStartTransaction"],
        )
        self.assertEqual(cp["commands"][0]["result"]["configurationKey"][0]["value"], "SN-CMD")
        self.assertEqual(cp["commands"][1]["result"]["status"], "Accepted")

    async def test_callerror_from_charge_point_is_recorded(self):
        reader, writer, _ = await self._connect(path="/ocpp/CP-ERR")
        await send_call(
            writer,
            [2, "b", "BootNotification", {"chargePointVendor": "V", "chargePointModel": "M"}],
        )
        await read_server_text(reader)
        # Manually trigger a server CALL and answer with CALLERROR.
        ws = self.server._cp_by_id["CP-ERR"]
        task = asyncio.create_task(
            self.server._send_call("CP-ERR", ws, "GetConfiguration", {"key": ["SomeKey"]})
        )
        call = json.loads(await read_server_text(reader))
        await send_call(writer, [4, call[1], "NotSupported", "nope", {}])
        result = await task
        self.assertEqual(result["error"]["errorCode"], "NotSupported")
        events = self.server.snapshot()["events"]
        self.assertTrue(any(e.get("kind") == "callerror" for e in events))


if __name__ == "__main__":
    unittest.main()

"""Command line interface for the Rheidon field investigation toolkit."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, a002, cloud, ocpp
from . import ble as ble_mod
from . import netprobe
from .evidence import pack_evidence, redact_obj


def _now_tag() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _out_dir(path: str | None, default_prefix: str) -> Path:
    if path:
        out = Path(path)
    else:
        out = Path("evidence") / f"{default_prefix}-{_now_tag()}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _pack_output(out: Path, redact_ips: bool = False) -> Path | None:
    """Create a redacted sibling zip for an evidence directory."""
    zip_path = out.parent / f"{out.name}-redacted.zip"
    try:
        res = pack_evidence(out, zip_path, redact_ips=redact_ips)
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] could not create zip: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None
    print(f"[evidence] wrote {res['out_zip']} ({res['file_count']} files)")
    for err in res.get("errors", []):
        print(f"  [warn] {err}", file=sys.stderr)
    return Path(res["out_zip"])


def cmd_probe(args: argparse.Namespace) -> int:
    print(f"[probe] scanning local subnets and local-control surfaces ...", flush=True)
    report = netprobe.run_probe(args)
    out = _out_dir(args.out, "probe")
    (out / "probe.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "probe.md").write_text(netprobe.render_markdown(report), encoding="utf-8")
    hosts = report.get("hosts", [])
    print(f"[probe] subnets: {', '.join(report.get('scanned_subnets', [])) or 'none'}")
    if report.get("tcp_port_scan"):
        print(f"[probe] TCP port probe enabled: {report.get('scanned_ports')}")
    else:
        print("[probe] TCP port probe disabled (no port scan; pass --scan-ports to opt in)")
    print(f"[probe] hosts responding: {len(hosts)}")
    for h in hosts:
        ports_txt = h.get("open_ports") if report.get("tcp_port_scan") else "not scanned"
        print(f"  - {h['ip']} ping={h.get('ping')} open_ports={ports_txt}")
    ap = report.get("ap_mode_192_168_4_1", {})
    print(f"[probe] 192.168.4.1 reachable={ap.get('reachable')} ports={ap.get('ports')}")
    print(f"[probe] mDNS records={len(report.get('mdns', {}).get('records', []))} "
          f"SSDP responses={len(report.get('ssdp', {}).get('responses', []))}")
    print(f"[probe] written: {out / 'probe.json'} and {out / 'probe.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0


def cmd_ble_scan(args: argparse.Namespace) -> int:
    print(f"[ble] scanning for {args.timeout:.0f}s ...", flush=True)
    if args.backend == "bluetoothctl":
        devices = ble_mod.scan_bluetoothctl(timeout=args.timeout, show_all=args.all)
    else:
        try:
            devices = asyncio.run(ble_mod.scan_ble(timeout=args.timeout, show_all=args.all))
        except RuntimeError as exc:
            if args.backend == "auto":
                print(f"[warn] {exc}\n[warn] falling back to bluetoothctl scan", flush=True)
                devices = ble_mod.scan_bluetoothctl(timeout=args.timeout, show_all=args.all)
            else:
                print(f"error: {exc}", file=sys.stderr)
                return 2
    for d in devices:
        print(
            f"  {d.get('address')}  rssi={d.get('rssi')}  name={d.get('name')!r}  "
            f"model={d.get('model')!r} device_no={d.get('device_no')!r} "
            f"allowed={d.get('allowed_name')}"
        )
        if d.get("manufacturer_data"):
            print(f"      manufacturer_data={d['manufacturer_data']}")
        if d.get("service_uuids"):
            print(f"      service_uuids={d['service_uuids']}")
    if not devices:
        print("  (no matching devices; use --all to show every advertiser)")
    if args.out:
        out = _out_dir(args.out, "ble-scan")
        (out / "ble-scan.json").write_text(json.dumps(devices, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[ble] written: {out / 'ble-scan.json'}")
        if not args.no_pack:
            _pack_output(out, redact_ips=args.redact_ips)
    return 0


async def _ble_probe_async(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any]]:
    target = await ble_mod.resolve_target(
        args.address,
        args.name_suffix,
        scan_timeout=args.scan_timeout,
        backend=args.backend,
    )
    session = ble_mod.RheidonBleSession(
        target["address"],
        auto_ack=not args.no_ack,
        psk_wait=args.psk_wait,
        auth_wait=args.auth_wait,
    )
    try:
        await session.connect()
        await session.setup()
        if args.query_firmware:
            await session.query_firmware()
            await asyncio.sleep(1.0)
        if args.sync_time:
            await session.sync_time()
            await asyncio.sleep(1.0)
        await session.listen(args.duration)
    finally:
        await session.close()
    return target, session.snapshot()


def _render_ble_markdown(result: dict[str, Any]) -> str:
    lines = ["# Rheidon BLE probe", ""]
    lines.append(f"- Timestamp (UTC): `{result['timestamp_utc']}`")
    t = result["target"]
    lines.append(f"- Target: `{t.get('name')}` address=`{t.get('address')}` source={t.get('source')}")
    lines.append(f"- Duration: {result['duration']} s")
    lines.append("")
    lines.append("## GATT")
    for svc in result["session"].get("gatt", []):
        lines.append(f"- **{svc['short']}** `{svc['uuid']}`")
        for ch in svc.get("characteristics", []):
            lines.append(f"  - {ch['short']} props={ch['properties']} handle={ch.get('handle')}")
    lines.append("")
    lines.append("## Handshake")
    for k, v in result["session"].get("handshake", {}).items():
        lines.append(f"- {k}: `{v}`")
    lines.append(f"- subscribed: {result['session'].get('subscribed')}")
    lines.append("")
    lines.append("## Final decoded state")
    lines.append("```json")
    lines.append(json.dumps(result["session"].get("state"), indent=2, ensure_ascii=False))
    lines.append("```")
    lines.append("")
    lines.append("## Events")
    for ev in result["session"].get("events", []):
        dec = ev.get("decoded") or {}
        dtype = dec.get("type") if isinstance(dec, dict) else None
        summary = ""
        if dtype == "telemetry":
            summary = " ".join(
                f"L{i+1}:{p['voltage']}V/{p['current']}A/{p['power']}kW/{p['kwh']}kWh"
                for i, p in enumerate(dec.get("phases", []))
            )
        elif dtype == "status_report":
            summary = f"{dec.get('status_name')} err={dec.get('error_code')} seq={dec.get('seq')} sum_ok={dec.get('checksum_ok')}"
        elif dtype == "parameter_report":
            summary = f"param={dec.get('param_id')} kind={dec.get('kind')} seq={dec.get('seq')} sum_ok={dec.get('checksum_ok')} data={dec.get('data_hex')}"
        elif dtype == "config_response":
            summary = f"cmd={dec.get('cmd')} status={dec.get('status')} err={dec.get('error_name')} sum_ok={dec.get('checksum_ok')}"
        elif dtype == "json":
            summary = json.dumps(dec.get("payload"), ensure_ascii=False)
        lines.append(f"- `{ev['ts']}` {ev['dir']} **{ev['char']}** `{ev['hex']}` {summary}")
    lines.append("")
    return "\n".join(lines)


def cmd_ble_probe(args: argparse.Namespace) -> int:
    try:
        target, snapshot = asyncio.run(_ble_probe_async(args))
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "duration": args.duration,
        "session": snapshot,
    }
    out = _out_dir(args.out, "ble-probe")
    (out / "ble-probe.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "ble-probe.md").write_text(_render_ble_markdown(result), encoding="utf-8")
    st = snapshot.get("state", {})
    print(f"[ble] events captured: {len(snapshot.get('events', []))}")
    print(f"[ble] final status: {st.get('status')}")
    print(f"[ble] final telemetry: {st.get('telemetry')}")
    print(f"[ble] params: {list(st.get('params', {}).keys())}")
    print(f"[ble] written: {out / 'ble-probe.json'} and {out / 'ble-probe.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0


async def _ble_control_async(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any]]:
    target = await ble_mod.resolve_target(
        args.address,
        args.name_suffix,
        scan_timeout=args.scan_timeout,
        backend=args.backend,
    )
    session = ble_mod.RheidonBleSession(target["address"], auto_ack=not args.no_ack)
    try:
        await session.connect()
        await session.setup()
        await asyncio.sleep(0.5)
        if args.set_current is not None:
            await session.set_current(args.set_current)
            await asyncio.sleep(0.5)
        if args.set_mode is not None:
            await session.set_mode(args.set_mode)
            await asyncio.sleep(0.5)
        if args.set_delay is not None:
            h, m, s = args.set_delay
            await session.set_delay(h, m, s)
            await asyncio.sleep(0.5)
        if args.plug_now is not None:
            await session.set_plug_now(args.plug_now == "on")
            await asyncio.sleep(0.5)
        if args.start:
            amps = args.amps if args.amps is not None else args.set_current
            if amps is None:
                raise ValueError("--start requires --amps or --set-current")
            if not args.force_current and not (6 <= amps <= 16):
                raise ValueError(f"charge current {amps} A outside 6..16 A (use --force-current to override)")
            await session.start_charging(amps)
        if args.stop:
            await session.stop_charging()
        await session.listen(args.listen)
    finally:
        await session.close()
    return target, session.snapshot()


def cmd_ble_control(args: argparse.Namespace) -> int:
    if not args.yes:
        print(
            "Refusing to send control commands without --yes (this changes charger state).",
            file=sys.stderr,
        )
        return 2
    if args.amps is not None and not args.force_current and not (6 <= args.amps <= 16):
        print(
            f"error: --amps {args.amps} outside 6..16 A for the 11K model (use --force-current to override)",
            file=sys.stderr,
        )
        return 2
    if args.set_current is not None and not args.force_current and not (6 <= args.set_current <= 16):
        print(
            f"error: --set-current {args.set_current} outside 6..16 A for the 11K model "
            "(use --force-current to override)",
            file=sys.stderr,
        )
        return 2
    if args.start and args.amps is None and args.set_current is None:
        print("error: --start requires --amps or --set-current", file=sys.stderr)
        return 2
    if not any(
        [
            args.set_current is not None,
            args.set_mode is not None,
            args.set_delay is not None,
            args.plug_now is not None,
            args.start,
            args.stop,
        ]
    ):
        print("error: nothing to do; pass one of --set-current/--set-mode/--set-delay/--plug-now/--start/--stop", file=sys.stderr)
        return 2
    try:
        target, snapshot = asyncio.run(_ble_control_async(args))
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "session": snapshot,
    }
    out = _out_dir(args.out, "ble-control")
    (out / "ble-control.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ble] final status: {snapshot.get('state', {}).get('status')}")
    print(f"[ble] written: {out / 'ble-control.json'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0


def cmd_ocpp_listen(args: argparse.Namespace) -> int:
    state_changing = bool(
        args.remote_start or args.remote_stop or args.set_current is not None
    )
    if state_changing and not args.yes:
        print(
            "Refusing to send state-changing OCPP commands without --yes "
            "(--remote-start/--remote-stop/--set-current change charger state).",
            file=sys.stderr,
        )
        return 2
    if args.set_current is not None and not args.force_current and not (6 <= args.set_current <= 16):
        print(
            f"error: --set-current {args.set_current} outside 6..16 A for the 11K model "
            "(use --force-current to override)",
            file=sys.stderr,
        )
        return 2
    get_config = (
        [k.strip() for k in args.get_config.split(",") if k.strip()]
        if args.get_config
        else None
    )
    server = ocpp.OcppProbeServer(
        host=args.host,
        port=args.port,
        get_config=get_config,
        set_current=args.set_current,
        remote_start=args.remote_start,
        remote_stop=args.remote_stop,
        transaction_id=args.transaction_id,
        connector=args.connector,
    )
    duration = args.duration if args.duration and args.duration > 0 else 0.0
    if duration:
        print(f"[ocpp] listening for up to {duration:.0f}s (Ctrl-C stops early)", flush=True)
    else:
        print("[ocpp] listening until Ctrl-C", flush=True)
    try:
        asyncio.run(server.run(duration=duration))
    except KeyboardInterrupt:
        # asyncio.run cancels the task; server.run's finally already closed the socket.
        print("\n[ocpp] stopped by user", flush=True)
    except OSError as exc:
        print(f"error: could not listen on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    result = server.snapshot()
    out = _out_dir(args.out, "ocpp")
    (out / "ocpp.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out / "ocpp.md").write_text(ocpp.render_markdown(result), encoding="utf-8")
    print(f"[ocpp] connections: {len(result.get('connections', []))}")
    cps = result.get("state", {}).get("charge_points", {})
    for cp_id, cp in cps.items():
        boot = cp.get("boot") or {}
        print(
            f"[ocpp] cp={cp_id} model={boot.get('chargePointModel')!r} "
            f"fw={boot.get('firmwareVersion')!r} statuses={cp.get('statuses')}"
        )
    print(f"[ocpp] written: {out / 'ocpp.json'} and {out / 'ocpp.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0


def cmd_cloud_probe(args: argparse.Namespace) -> int:
    print("[cloud] probing Rheidon cloud API ...", flush=True)
    report = cloud.probe_cloud(args)
    out = _out_dir(args.out, "cloud-probe")
    (out / "cloud-probe.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out / "cloud-probe.md").write_text(
        cloud.render_cloud_probe_markdown(redact_obj(report)), encoding="utf-8"
    )
    devices = report.get("devices", [])
    print(f"[cloud] authenticated: {report.get('auth', {}).get('method')} "
          f"user_id={report.get('auth', {}).get('user_id')}")
    print(f"[cloud] device list ({report.get('list_endpoint')}): {len(devices)}")
    for dev in devices:
        print(
            f"  - deviceNo={dev.get('deviceNo')} model={dev.get('deviceModel')!r} "
            f"name={dev.get('devName')!r} online={dev.get('online')} status={dev.get('status')} "
            f"devId={dev.get('devId')} id={dev.get('id')}"
        )
    for item in report.get("device_details", []):
        label = item.get("label")
        detail = item.get("detail") or {}
        keys = ", ".join(sorted(detail.keys()))
        print(f"[cloud] detail {label}: {len(detail)} fields: {keys}")
    mqtt = report.get("mqtt")
    if mqtt:
        print(
            f"[cloud] mqtt connected={mqtt.get('connected')} "
            f"messages={len(mqtt.get('messages', []))} error={mqtt.get('error')}"
        )
    for err in report.get("errors", []):
        print(f"[warn] {err}", file=sys.stderr)
    print(f"[cloud] written: {out / 'cloud-probe.json'} and {out / 'cloud-probe.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0


def cmd_cloud_mqtt(args: argparse.Namespace) -> int:
    device_nos = []
    for item in args.device_no or []:
        device_nos.extend(x.strip() for x in item.split(",") if x.strip())
    topics = [x.strip() for x in (args.topics or "").split(",") if x.strip()]
    if not device_nos and not topics:
        print("error: pass --device-no <deviceNo> and/or --topics <topic1,topic2>", file=sys.stderr)
        return 2
    username = args.mqtt_username or os.environ.get("RHEIDON_MQTT_USERNAME")
    password = args.mqtt_password or os.environ.get("RHEIDON_MQTT_PASSWORD")
    print(
        f"[cloud] MQTT capture for {args.duration:.0f}s "
        f"(wss://{args.mqtt_host or cloud.MQTT_HOST}:{args.mqtt_port or cloud.MQTT_PORT}"
        f"{args.mqtt_path or cloud.MQTT_PATH}) ...",
        flush=True,
    )
    capture = cloud.capture_mqtt(
        device_nos,
        duration=args.duration,
        user_id=args.user_id,
        topics=topics or None,
        host=args.mqtt_host or cloud.MQTT_HOST,
        port=args.mqtt_port or cloud.MQTT_PORT,
        path=args.mqtt_path or cloud.MQTT_PATH,
        username=username,
        password=password,
        timeout=args.timeout,
    )
    out = _out_dir(args.out, "cloud-mqtt")
    (out / "cloud-mqtt.json").write_text(
        json.dumps(capture, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out / "cloud-mqtt.md").write_text(
        cloud.render_mqtt_markdown(redact_obj(capture)), encoding="utf-8"
    )
    print(
        f"[cloud] connected={capture.get('connected')} "
        f"subscribed={len(capture.get('subscribed', []))} "
        f"messages={len(capture.get('messages', []))}"
    )
    if capture.get("error"):
        print(f"error: {capture['error']}", file=sys.stderr)
    for msg in capture.get("messages", [])[:20]:
        payload = json.dumps(msg.get("payload"), ensure_ascii=False)
        print(f"  - {msg.get('ts')} {cloud.redact_topic(msg.get('topic', ''))} {payload[:300]}")
    print(f"[cloud] written: {out / 'cloud-mqtt.json'} and {out / 'cloud-mqtt.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0 if not capture.get("error") else 1


def cmd_cloud_control(args: argparse.Namespace) -> int:
    state_changing = any(
        [
            args.start,
            args.stop,
            args.set_current is not None,
            args.set_mode is not None,
            args.set_delay_min is not None,
            args.plug_now is not None,
        ]
    )
    if not state_changing:
        print(
            "error: nothing to do; pass one of --start/--stop/--set-current/"
            "--set-mode/--set-delay-min/--plug-now",
            file=sys.stderr,
        )
        return 2
    if not args.yes:
        print(
            "Refusing to send cloud control commands without --yes "
            "(these change charger state).",
            file=sys.stderr,
        )
        return 2
    if args.set_current is not None and not args.force_current and not (6 <= args.set_current <= 16):
        print(
            f"error: --set-current {args.set_current} outside 6..16 A for the 11K model "
            "(use --force-current to override)",
            file=sys.stderr,
        )
        return 2
    if args.set_delay_min is not None and not (0 <= args.set_delay_min <= 720):
        print(
            "error: --set-delay-min must be 0..720 minutes (0 disables delayed charging)",
            file=sys.stderr,
        )
        return 2
    if not args.dev_id and not args.device_no:
        print("error: pass --device-no <deviceNo> or --dev-id <devId>", file=sys.stderr)
        return 2
    try:
        client, auth = cloud.open_client(args)
    except cloud.CloudError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    dev_id = args.dev_id
    device_no = args.device_no
    bind_id = None
    detail_before: dict[str, Any] | None = None
    errors: list[str] = []
    if not dev_id or not device_no:
        try:
            if device_no:
                detail_before = client.device_detail(device_no=device_no)
            else:
                devices, _ = client.list_devices()
                dev = cloud.find_device(devices, dev_id)
                if dev and dev.get("deviceNo"):
                    device_no = str(dev["deviceNo"])
                    detail_before = client.device_detail(device_no=device_no)
                else:
                    devices, _ = client.list_devices()
                    dev = next((d for d in devices if str(d.get("devId")) == str(dev_id)), None)
                    if dev:
                        device_no = str(dev.get("deviceNo") or "") or None
                        detail_before = client.device_detail(device_no=device_no)
            if detail_before:
                dev_id = dev_id or str(detail_before.get("devId") or "") or None
                device_no = device_no or str(detail_before.get("deviceNo") or "") or None
                bind_id = str(detail_before.get("id") or "") or None
        except cloud.CloudError as exc:
            errors.append(f"detail: {exc}")
    if not dev_id:
        print("error: could not resolve devId for the selected device", file=sys.stderr)
        return 1

    requests_log: list[dict[str, Any]] = []

    def run_action(name: str, fn: Any) -> None:
        print(f"[cloud] {name} ...", flush=True)
        try:
            data = fn()
            requests_log.append({"action": name, "ok": True, "response": cloud._strip_secrets(data)})
            print(f"[cloud] {name}: ok response={json.dumps(cloud._strip_secrets(data), ensure_ascii=False)[:300]}")
        except cloud.CloudError as exc:
            requests_log.append({"action": name, "ok": False, "error": str(exc)})
            errors.append(f"{name}: {exc}")
            print(f"[warn] {name}: {exc}", file=sys.stderr)

    if args.set_current is not None:
        run_action("set_current", lambda: client.set_charge_current(dev_id, args.set_current))
    if args.set_mode is not None:
        run_action("set_mode", lambda: client.set_charge_mode(dev_id, args.set_mode))
    if args.set_delay_min is not None:
        run_action(
            "set_delay",
            lambda: client.set_charge_delay(
                dev_id, args.set_delay_min, endpoint=args.delay_endpoint
            ),
        )
    if args.plug_now is not None:
        run_action("plug_now", lambda: client.set_plug_now(dev_id, args.plug_now == "on"))
    if args.start:
        run_action("start", lambda: client.start_charging(dev_id))
    if args.stop:
        run_action("stop", lambda: client.stop_charging(dev_id))

    detail_after = None
    try:
        if device_no:
            detail_after = client.device_detail(device_no=device_no)
        elif bind_id:
            detail_after = client.device_detail(bind_id=bind_id)
        else:
            detail_after = client.device_detail(dev_id=dev_id)
    except cloud.CloudError as exc:
        errors.append(f"detail_after: {exc}")

    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "auth": {"method": auth.get("method"), "user_id": auth.get("user_id")},
        "device": {"device_no": device_no, "dev_id": dev_id},
        "requests": requests_log,
        "detail_before": cloud._strip_secrets(detail_before) if detail_before else None,
        "detail_after": cloud._strip_secrets(detail_after) if detail_after else None,
        "errors": errors,
    }
    out = _out_dir(args.out, "cloud-control")
    (out / "cloud-control.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out / "cloud-control.md").write_text(
        cloud.render_cloud_control_markdown(redact_obj(result)), encoding="utf-8"
    )
    print(f"[cloud] written: {out / 'cloud-control.json'} and {out / 'cloud-control.md'}")
    if not args.no_pack:
        _pack_output(out, redact_ips=args.redact_ips)
    return 0 if not errors else 1


def cmd_decode(args: argparse.Namespace) -> int:
    raw = " ".join(args.hex).strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"error: invalid JSON: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"type": "json", "payload": obj}, indent=2, ensure_ascii=False))
        return 0
    clean = "".join(ch for ch in raw if ch in "0123456789abcdefABCDEF")
    if len(clean) % 2 != 0:
        print("error: odd number of hex digits", file=sys.stderr)
        return 2
    try:
        data = bytes.fromhex(clean)
    except ValueError as exc:
        print(f"error: invalid hex: {exc}", file=sys.stderr)
        return 2
    if not data:
        print("error: empty input", file=sys.stderr)
        return 2
    obj = a002.decode_json_notification(data)
    if obj is not None:
        print(json.dumps({"type": "json", "payload": obj}, indent=2, ensure_ascii=False))
        return 0
    print(json.dumps(a002.parse_frame(data), indent=2, ensure_ascii=False))
    return 0


def cmd_encode(args: argparse.Namespace) -> int:
    action = args.action
    if action == "current":
        data = a002.cmd_change_current(args.amps)
    elif action == "mode":
        data = a002.cmd_set_charge_mode(args.mode)
    elif action == "delay":
        h, m, s = args.delay
        data = a002.cmd_set_delay(h, m, s)
    elif action == "query-firmware":
        data = a002.cmd_query_firmware_version()
    elif action == "sync-time":
        data = a002.cmd_sync_time()
    elif action == "plug-now":
        data = a002.cmd_set_plug_now(args.enable == "on")
    elif action == "start":
        data = a002.cmd_start_charging(args.amps)
    elif action == "stop":
        data = a002.cmd_stop_charging()
    elif action == "ack":
        data = a002.ack_report(args.seq, args.type)
    elif action == "auth":
        data = a002.auth_payload()
    else:  # pragma: no cover
        print("error: unknown action", file=sys.stderr)
        return 2
    print(" ".join(f"{b:02X}" for b in data))
    return 0


def cmd_evidence_pack(args: argparse.Namespace) -> int:
    try:
        res = pack_evidence(args.input_dir, args.out, redact_ips=args.redact_ips)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"[evidence] wrote {res['out_zip']} ({res['file_count']} files)")
    if res.get("errors"):
        for e in res["errors"]:
            print(f"  [warn] {e}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rheidon_toolkit.py",
        description="Rheidon WB500 11K local investigation toolkit (BLE A002 + network probes)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # probe
    sp = sub.add_parser("probe", help="network baseline + local-control surface probe (no port scan by default)")
    sp.add_argument("--out", help="output directory (default evidence/probe-<timestamp>)")
    sp.add_argument("--scan-ports", action="store_true", help="opt in to TCP connect sweep of local hosts")
    sp.add_argument("--ports", help="comma-separated TCP ports to probe (implies --scan-ports)")
    sp.add_argument("--max-hosts", type=int, default=254)
    sp.add_argument("--tcp-timeout", type=float, default=0.35)
    sp.add_argument("--no-ping", action="store_true")
    sp.add_argument("--mdns-timeout", type=float, default=2.0)
    sp.add_argument("--ssdp-timeout", type=float, default=2.0)
    sp.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    sp.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    sp.set_defaults(func=cmd_probe)

    # ble
    sb = sub.add_parser("ble", help="BLE scan / probe / control")
    bsub = sb.add_subparsers(dest="ble_command", required=True)

    bs = bsub.add_parser("scan", help="scan for Rheidon BLE advertisers")
    bs.add_argument("--timeout", type=float, default=12.0)
    bs.add_argument("--all", action="store_true", help="show all advertisers, not just Rheidon prefixes")
    bs.add_argument("--backend", choices=["auto", "bleak", "bluetoothctl"], default="auto")
    bs.add_argument("--out", help="optional output directory for ble-scan.json")
    bs.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    bs.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    bs.set_defaults(func=cmd_ble_scan)

    bp = bsub.add_parser("probe", help="connect and capture notifications (read-only by default)")
    bp.add_argument("--address", help="BLE address / BlueZ object path")
    bp.add_argument("--name-suffix", help="last 8 chars (deviceNo) of BLE name, or substring")
    bp.add_argument("--scan-timeout", type=float, default=12.0)
    bp.add_argument("--backend", choices=["auto", "bleak", "bluetoothctl"], default="auto")
    bp.add_argument("--duration", type=float, default=20.0, help="seconds to listen after setup")
    bp.add_argument("--query-firmware", action="store_true", help="send read-only firmware query on C307")
    bp.add_argument("--sync-time", action="store_true", help="send sync-time command (writes charger clock)")
    bp.add_argument("--no-ack", action="store_true", help="do not send C309 ACKs for reports")
    bp.add_argument("--psk-wait", type=float, default=12.0)
    bp.add_argument("--auth-wait", type=float, default=14.0)
    bp.add_argument("--out", help="output directory (default evidence/ble-probe-<timestamp>)")
    bp.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    bp.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    bp.set_defaults(func=cmd_ble_probe)

    bc = bsub.add_parser("control", help="send control commands (requires --yes)")
    bc.add_argument("--address")
    bc.add_argument("--name-suffix")
    bc.add_argument("--scan-timeout", type=float, default=12.0)
    bc.add_argument("--backend", choices=["auto", "bleak", "bluetoothctl"], default="auto")
    bc.add_argument("--set-current", type=int, help="charge current limit in amps (6..16)")
    bc.add_argument("--set-mode", help="plug_now / eco / max / manual or 0..3")
    bc.add_argument("--set-delay", nargs=3, type=int, metavar=("H", "M", "S"))
    bc.add_argument("--plug-now", choices=["on", "off"])
    bc.add_argument("--start", action="store_true")
    bc.add_argument("--stop", action="store_true")
    bc.add_argument("--amps", type=int, help="current for --start")
    bc.add_argument("--force-current", action="store_true", help="allow current outside 6..16 A")
    bc.add_argument("--listen", type=float, default=4.0, help="seconds to listen after commands")
    bc.add_argument("--no-ack", action="store_true")
    bc.add_argument("--yes", action="store_true", help="confirm state-changing commands")
    bc.add_argument("--out", help="output directory")
    bc.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    bc.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    bc.set_defaults(func=cmd_ble_control)

    # ocpp
    so = sub.add_parser("ocpp", help="local OCPP 1.6J listener (LAN control path for newer revisions)")
    osub = so.add_subparsers(dest="ocpp_command", required=True)
    ol = osub.add_parser("listen", help="run a minimal local OCPP CSMS listener and log charge-point traffic")
    ol.add_argument("--host", default="0.0.0.0", help="listen address (default 0.0.0.0)")
    ol.add_argument("--port", type=int, default=9000, help="listen port (default 9000)")
    ol.add_argument("--duration", type=float, default=0.0, help="seconds to listen; 0 = until Ctrl-C")
    ol.add_argument("--get-config", metavar="KEYS", help="comma-separated OCPP keys to request after boot")
    ol.add_argument("--set-current", type=int, metavar="AMPS", help="after boot, send SetChargingProfile limit (6..16 A; needs --yes)")
    ol.add_argument("--remote-start", metavar="IDTAG", help="after boot, send RemoteStartTransaction (needs --yes)")
    ol.add_argument("--remote-stop", action="store_true", help="send RemoteStopTransaction (needs --yes)")
    ol.add_argument("--transaction-id", type=int, help="transaction id for --remote-stop (else use latest seen)")
    ol.add_argument("--connector", type=int, default=1, help="connector id for start/profile commands (default 1)")
    ol.add_argument("--force-current", action="store_true", help="allow current outside 6..16 A")
    ol.add_argument("--yes", action="store_true", help="confirm state-changing commands")
    ol.add_argument("--out", help="output directory (default evidence/ocpp-<timestamp>)")
    ol.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    ol.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    ol.set_defaults(func=cmd_ocpp_listen)

    # cloud
    sc = sub.add_parser("cloud", help="Rheidon cloud REST/MQTT fallback (official account; redacts secrets)")
    csub = sc.add_subparsers(dest="cloud_command", required=True)

    def add_cloud_auth(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--username", help="official Rheidon+ account email (or RHEIDON_USERNAME)")
        sp.add_argument("--password", help="account password (or RHEIDON_PASSWORD; env is safer)")
        sp.add_argument("--token", help="existing bearer token (or RHEIDON_TOKEN)")
        sp.add_argument("--api-base", default=cloud.API_BASE_URL, help=argparse.SUPPRESS)
        sp.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds")

    cp = csub.add_parser("probe", help="login/token, fetch device list + detail, optionally capture MQTT")
    add_cloud_auth(cp)
    cp.add_argument("--device-no", help="select one device (default: all devices)")
    cp.add_argument("--mqtt-duration", type=float, default=10.0, help="seconds to capture MQTT (0 disables)")
    cp.add_argument("--no-mqtt", action="store_true", help="skip the MQTT capture entirely")
    cp.add_argument("--topic", action="append", help="extra MQTT topic to capture (may repeat)")
    cp.add_argument("--user-id", help="user id for /user/<id>/notify subscription")
    cp.add_argument("--mqtt-username", help="override shared app broker username")
    cp.add_argument("--mqtt-password", help="override shared app broker password")
    cp.add_argument("--mqtt-host", help=argparse.SUPPRESS)
    cp.add_argument("--mqtt-port", type=int, help=argparse.SUPPRESS)
    cp.add_argument("--mqtt-path", help=argparse.SUPPRESS)
    cp.add_argument("--out", help="output directory (default evidence/cloud-probe-<timestamp>)")
    cp.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    cp.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    cp.set_defaults(func=cmd_cloud_probe)

    cm = csub.add_parser("mqtt", help="connect to the cloud MQTT-over-WebSocket feed and capture messages")
    cm.add_argument("--device-no", action="append", help="deviceNo to subscribe to (may repeat/comma-separate)")
    cm.add_argument("--topics", help="comma-separated explicit MQTT topics to subscribe to")
    cm.add_argument("--user-id", help="also subscribe to /user/<id>/notify")
    cm.add_argument("--duration", type=float, default=20.0, help="seconds to capture (default 20)")
    cm.add_argument("--mqtt-username", help="override shared app broker username (or RHEIDON_MQTT_USERNAME)")
    cm.add_argument("--mqtt-password", help="override shared app broker password (or RHEIDON_MQTT_PASSWORD)")
    cm.add_argument("--mqtt-host", default=cloud.MQTT_HOST, help=argparse.SUPPRESS)
    cm.add_argument("--mqtt-port", type=int, default=cloud.MQTT_PORT, help=argparse.SUPPRESS)
    cm.add_argument("--mqtt-path", default=cloud.MQTT_PATH, help=argparse.SUPPRESS)
    cm.add_argument("--timeout", type=float, default=20.0)
    cm.add_argument("--out", help="output directory (default evidence/cloud-mqtt-<timestamp>)")
    cm.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    cm.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    cm.set_defaults(func=cmd_cloud_mqtt)

    cc = csub.add_parser("control", help="send cloud control commands (requires --yes)")
    add_cloud_auth(cc)
    cc.add_argument("--device-no", help="deviceNo (resolves devId via cloud detail/list)")
    cc.add_argument("--dev-id", help="devId directly (skips resolution)")
    cc.add_argument("--set-current", type=int, help="charge current limit in amps (6..16)")
    cc.add_argument("--set-mode", choices=list(cloud.VALID_MODE_TYPES), help="charge mode")
    cc.add_argument("--set-delay-min", type=int, help="delayed-charge time in minutes (0..720; 0 disables)")
    cc.add_argument("--delay-endpoint", choices=list(cloud.VALID_DELAY_ENDPOINTS), default="delay2",
                    help="delay API variant (default delay2; delay also exists in bundle)")
    cc.add_argument("--plug-now", choices=["on", "off"])
    cc.add_argument("--start", action="store_true", help="start charging")
    cc.add_argument("--stop", action="store_true", help="stop charging")
    cc.add_argument("--force-current", action="store_true", help="allow current outside 6..16 A")
    cc.add_argument("--yes", action="store_true", help="confirm state-changing commands")
    cc.add_argument("--out", help="output directory (default evidence/cloud-control-<timestamp>)")
    cc.add_argument("--no-pack", action="store_true", help="do not create a redacted zip after writing evidence")
    cc.add_argument("--redact-ips", action="store_true", help="mask private IPv4 host bits in the zip")
    cc.set_defaults(func=cmd_cloud_control)

    # decode / encode
    sd = sub.add_parser("decode", help="decode a hex A002 frame or FF02 JSON notification")
    sd.add_argument("hex", nargs="+", help="hex bytes, e.g. '81 00 ...'")
    sd.set_defaults(func=cmd_decode)

    se = sub.add_parser("encode", help="encode an A002 command to hex")
    esub = se.add_subparsers(dest="action", required=True)
    e = esub.add_parser("current"); e.add_argument("amps", type=int)
    e = esub.add_parser("mode"); e.add_argument("mode")
    e = esub.add_parser("delay"); e.add_argument("delay", nargs=3, type=int, metavar=("H", "M", "S"))
    esub.add_parser("query-firmware")
    esub.add_parser("sync-time")
    e = esub.add_parser("plug-now"); e.add_argument("enable", choices=["on", "off"])
    e = esub.add_parser("start"); e.add_argument("amps", type=int)
    esub.add_parser("stop")
    e = esub.add_parser("ack"); e.add_argument("seq", type=lambda x: int(x, 0)); e.add_argument("type", type=lambda x: int(x, 0))
    esub.add_parser("auth")
    se.set_defaults(func=cmd_encode)

    # evidence
    sv = sub.add_parser("evidence", help="evidence redaction / packaging")
    vsub = sv.add_subparsers(dest="evidence_command", required=True)
    vp = vsub.add_parser("pack", help="redact and zip an evidence directory")
    vp.add_argument("input_dir")
    vp.add_argument("--out", required=True)
    vp.add_argument("--redact-ips", action="store_true")
    vp.set_defaults(func=cmd_evidence_pack)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

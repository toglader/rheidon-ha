# Rheidon WB500 11K → Home Assistant

Reverse-engineering notes, a **Home Assistant integration**, and a **field investigation
toolkit** for the Rheidon+ Android app and the Rheidon WB500 11K wallbox.

> ⚠️ **Cloud-based.** This integration controls the charger through the official Rheidon
> cloud (`api.rheidon-tech.com`), so it needs an internet connection and a Rheidon+
> account. This unit has no local LAN/OCPP control; BLE A002 is a mapped-but-unverified
> local option.

> Status: **v1.0.0** — static analysis of app 2.1.7 complete, and the **cloud integration
> is verified working** against the live charger (login, device list/detail, telemetry, and
> start/stop control). The unit is `WB500-11K-C-EU` (3-phase, 16 A). OCPP and the plain
> LAN path are ruled out (no OCPP menu in the app, no open TCP ports, zero listener
> connections). BLE A002 remains a mapped-but-unverified local fallback. The toolkit
> contains the probe/listener, the cloud client, and the A002 codec.

## TL;DR findings

- **Newer WB500-11K revisions support OCPP external management** (app menu
  `pages/Configuration/ocppManagement.vue`): you can point the charger at a local
  `ws://`/`wss://` OCPP server URL from the app. The charger connects **outbound** to your
  laptop/HA host, so no port is opened on the charger. The toolkit includes a minimal
  local OCPP 1.6J listener (`rheidon_toolkit.py ocpp listen`).
  - The menu is gated to models containing `Plus`, `PC`, `TEST`, or exact `-D/-E/-F`
    revisions (e.g. `WB500-11K-D`, `WB500-11K-E`, `WB500-11K-F`, `WB500-11K-Plus`).
    **Field result: this unit is plain `WB500-11K`, the official app has no OCPP /
    External management entry, and the listener received zero connections. OCPP is not
    usable on this charger.**
  - The charger's Wi-Fi interface is cloud-backed (REST at
    `https://api.rheidon-tech.com/app-api`, live updates via MQTT-over-WebSocket
    `wxs://mqtt.rheidon-tech.com/mqtt`), consistent with no open TCP ports. **Cloud
    REST/MQTT is the active fallback**; the toolkit includes `cloud probe`, `cloud mqtt`,
    and guarded `cloud control` commands (stdlib only).
- **BLE A002** (`productPro.vue`) is retained as the deferred local fallback: notify
  `C305` telemetry, notify `C308` status/params/OTA, write `C306` control, write `C307`
  config, write `C309` ACKs; optional `FF00` PSK service.
- **SoftAP `192.168.4.1`** is provisioning-only (`/scan`, `/wifi`, `/status`, `/confirm`),
  not a charging control API.
- **Wi-Fi module is 2.4 GHz only; no wired Ethernet port** on the WB500. "Ethernet/local"
  means the laptop/HA host is wired to the same router/LAN as the charger.
- App artifact provenance: APKPure XAPK, self-signed cert `CN=Android, OU=Android,
  O Google Inc.` (SHA-256 `147b106a…`); trust it only for static analysis, not account
  login.

Full protocol details: [`docs/findings.md`](docs/findings.md).
Artifact hashes/signature: [`docs/provenance.md`](docs/provenance.md).
Step-by-step field guide: [`docs/field-runbook.md`](docs/field-runbook.md).

## Repository layout

```
artifacts/rheidon-plus-2.1.7.xapk   original downloaded XAPK (untrusted mirror)
docs/
  findings.md                       protocol map & static analysis evidence
  provenance.md                     hashes, signing cert, trust notes
  field-runbook.md                  field procedure (cloud fallback + OCPP reference)
  ha-plan.md                        planned HA integration architecture
rheidon/
  cloud.py                          stdlib REST client + MQTT-over-WebSocket capture/control
  ocpp.py                           minimal stdlib OCPP 1.6J WebSocket listener
  netprobe.py                       LAN/mDNS/SSDP/SoftAP baseline probe (no port scan by default)
  a002.py                           A002 frame codec/parsers (stdlib; BLE fallback)
  ble.py                            bleak-based BLE scan/session/control (deferred)
  evidence.py                       redaction + zip packaging
  cli.py                            CLI implementation
rheidon_toolkit.py                  launcher script
tests/test_cloud.py                 offline cloud REST/MQTT/redaction tests
tests/test_ocpp.py                  offline OCPP WebSocket/OCPP tests
tests/test_toolkit.py               probe/redaction/parser tests
tests/test_a002.py                  offline A002 codec tests
requirements.txt                    bleak (optional; only for BLE commands)
evidence/                           field evidence output directory
```

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # bleak is optional (BLE only)
python3 -m unittest discover -s tests -v
```

### Offline helpers

```bash
python3 rheidon_toolkit.py encode current 10         # -> 01 0A 0B
python3 rheidon_toolkit.py encode start 16           # -> 01 10 00 00 11
python3 rheidon_toolkit.py decode "81 00 FC 08 40 06 60 0E 39 30 00 00"
python3 rheidon_toolkit.py decode '{"status":0,"message":"Ready","auth":"psk"}'

# Local smoke test of the OCPP listener (Ctrl-C to stop, or --duration N)
python3 rheidon_toolkit.py ocpp listen --host 127.0.0.1 --port 9000 --duration 5 --out evidence/ocpp-smoke --no-pack
```

### Cloud fallback (current path for the plain WB500-11K)

Use the **official Play/vendor Rheidon+ app account** and its credentials (never the
untrusted APKPure build). Prefer environment variables so secrets are not in shell
history:

```bash
export RHEIDON_USERNAME='you@example.com'
export RHEIDON_PASSWORD='...'

# 1. Read-only probe: login (token masked in output), device list, device detail,
#    and 10s of MQTT telemetry by default. Writes cloud-probe.json/.md + redacted zip.
python3 rheidon_toolkit.py cloud probe --out evidence/cloud1

# 2. Standalone MQTT capture for live telemetry discovery (no REST login needed):
python3 rheidon_toolkit.py cloud mqtt --device-no <deviceNo> --duration 30 --out evidence/cloud-mqtt

# 3. Guarded control tests (require --yes; changes charger state; 6..16 A limit):
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-current 6 --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-mode Manual --start --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --stop --out evidence/cloud-control
```

`cloud probe` also accepts an existing `--token` / `RHEIDON_TOKEN`, `--no-mqtt` or
`--mqtt-duration 0` to skip MQTT, and `--device-no` to narrow detail queries. Login tokens
and passwords are stripped from probe/control outputs before writing; the evidence packer
redacts device identifiers, user identifiers, and MQTT topic ids.

### Home Assistant integration

A custom component is in [`custom_components/rheidon/`](custom_components/rheidon/).
Install by copying that folder into `<ha-config>/custom_components/rheidon/`, restart
Home Assistant, then add the integration from **Settings → Devices & services → Add
integration → Rheidon EV Charger**.

- Config flow logs in with your official account email + password and lets you pick the
  charger by name/model.
- The coordinator polls `device detail` every 30 s (REST — the MQTT feed is event/charge
  driven and pushes nothing while idle).
- Entities: power (total + L2/L3), voltage (L1/L2/L3), total energy, charge progress,
  status/firmware/IP diagnostics, online/charging/fault binary sensors, a charge-current
  number (6–16 A), charge-mode select, plug-now switch, charge-delay number, and
  start/stop buttons.
- **Not yet verified live:** the control commands (start/stop/current/mode/delay/plug-now)
  and the `delay` vs `delay2` endpoint. Run `cloud control` from the field kit against your
  charger before relying on the control entities.

### At the charger site (Linux laptop on the same LAN / Ethernet to router)

```bash
# 1. network baseline: interfaces, routes, neighbors, ping sweep, mDNS/SSDP,
#    SoftAP 192.168.4.1 check; NO TCP port scan by default. Writes probe.json,
#    probe.md and a redacted zip automatically.
python3 rheidon_toolkit.py probe --out evidence/site1

# 2. Reference only for newer revisions: if the app shows "OCPP Settings /
#    External management", start a read-only local OCPP listener:
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 --out evidence/site1
```

# 3. in the app: set OCPP server URL to ws://<laptop-ip>:9000/ocpp, enable
#    external control; watch the listener log BootNotification/StatusNotification.

# 4. read-only interrogation (no state changes) after the first connection:
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --get-config ChargePointSerialNumber,ChargePointModel,FirmwareVersion,SupportedFeatureProfiles,HeartbeatInterval \
  --out evidence/site1

# 5. optional control test (requires --yes; changes charger state, 6..16 A limit):
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --set-current 6 --remote-start TESTTAG --connector 1 --out evidence/site1
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --remote-stop --transaction-id <id> --out evidence/site1
```

Every command that writes evidence creates a redacted sibling zip
(`evidence/site1-redacted.zip`); use `--no-pack` to skip that, `--redact-ips` to also mask
private IPv4 host bits. The final `evidence pack` step in the runbook ensures the zip
contains all files from the session.

If OCPP is absent on your unit, use the cloud fallback commands above (and optionally
the router-side passive capture in [`docs/field-runbook.md`](docs/field-runbook.md)).
BLE commands from the earlier phase (`ble scan`, `ble probe`, `ble control`) remain
available but are deferred for this field visit.

## Safety notes

- `probe` does **not** port-scan by default; `--scan-ports` / `--ports` is explicit opt-in.
- `ocpp listen` is read-only unless `--yes` is passed with `--set-current`,
  `--remote-start`, or `--remote-stop`.
- `ble probe` is read-only apart from protocol ACKs on `C309` (disable with `--no-ack`)
  and opt-in `--query-firmware` / `--sync-time`.
- `ble control` changes charger state and refuses to run without `--yes`; it limits
  current to 6–16 A unless `--force-current` is passed.
- `cloud control` changes charger state and refuses to run without `--yes`; it limits
  current to 6–16 A unless `--force-current` is passed and delay minutes to 0–720.
  `cloud probe` and `cloud control` strip tokens/passwords from output; pass credentials
  via environment variables where possible.
- Do not sign into a real Rheidon account with the APKPure build in `artifacts/`.

# Rheidon WB500 11K field kit — instructions (1.0.0)

This package is a standalone investigation toolkit for a Linux laptop taken to the
charger's site. It is based on static analysis of the Rheidon+ 2.1.7 Android app
(Rheidon WB500-11K family) plus the initial field probe on 2026-12-17.

**Field result:** this unit is plain `WB500-11K`; the official app has no OCPP / External
management setting, and `ocpp listen` on TCP 9000 received zero connections. The OCPP path
is ruled out for this charger. Do not port-scan it. The active fallback is **cloud
REST/MQTT** (section 2 below); deferred BLE A002 remains available in section 4. The
LAN/OCPP procedure in section 3 remains for reference and for other charger revisions.
Detailed protocol notes are in `docs/findings.md`; the full procedure is in
`docs/field-runbook.md`.

## 1. Prepare before leaving

On the Linux laptop (Ethernet to the same router as the charger is recommended):

```bash
unzip rheidon-ha-1.0.0.zip
cd rheidon-ha-1.0.0        # or whatever directory the zip extracts to

python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt        # bleak is optional (BLE commands only)
python3 -m unittest discover -s tests  # 72 offline tests, should all pass
```

The `probe`, `ocpp`, and `cloud` commands are stdlib-only and do not need `bleak`.

## 2. Cloud fallback (current recommended path)

Use the **official Rheidon+ app account** (never the untrusted APKPure build in the
repository). Prefer environment variables over CLI password flags:

```bash
export RHEIDON_USERNAME='you@example.com'
export RHEIDON_PASSWORD='...'
# or, if you already have a bearer token:
# export RHEIDON_TOKEN='...'

# Read-only probe: login (token is masked in output), device list, device detail,
# and up to 10s of MQTT capture by default. Writes cloud-probe.json/.md and zip.
python3 rheidon_toolkit.py cloud probe --out evidence/cloud1

# If you already know the deviceNo, narrow it and capture longer:
python3 rheidon_toolkit.py cloud probe --device-no <deviceNo> \
  --mqtt-duration 30 --out evidence/cloud1

# Standalone MQTT capture (no REST login; uses the shared app broker credential,
# overridable with RHEIDON_MQTT_USERNAME/RHEIDON_MQTT_PASSWORD):
python3 rheidon_toolkit.py cloud mqtt --device-no <deviceNo> \
  --duration 30 --out evidence/cloud-mqtt
```

If `cloud probe` reports `Incorrect account or password`, the request is fine — it is a
credential problem. In the official app, confirm your account is an **email + password**
account (if you registered with a phone number, pass that number as `--username`; if you
signed up via SMS/WeChat/Google/FB, set a password with the app's "forgot password" flow
first) and that the password has no typos/whitespace.

Check `cloud-probe.json` for the login response fields, the raw device records and
`device_details` (status, power, energy, `chargeCurrent`, `maxCurrent`, `modeType`,
`chargingMode`, `chargingYcModeStatus`, `chargingYcModeTime`, `plugNow`, etc.), and the
MQTT message payloads per topic. Then, only when the vehicle/load is safe and you can stop
it, test guarded control (these change state and require `--yes`):

```bash
# current limit (6..16 A for the 11K; --force-current overrides)
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-current 6 --out evidence/cloud-control

# mode (ECO / MAX / Manual / "Plug Now"), delay in minutes 0..720
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-mode Manual --set-delay-min 0 --out evidence/cloud-control

# start / stop / plug-now
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --start --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --stop --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --plug-now on --out evidence/cloud-control
```

Notes:
- Commands require either `--device-no` (resolved via `device detail`/list) or `--dev-id`.
- `cloud control` prints and records only sanitized responses, then re-fetches the device
  detail so you can see the resulting state. Tokens/passwords are not written to output.
- Two delay endpoints exist in the app (`/set/charge/delay` on Pro.vue and
  `/set/charge/delay2` on product.vue); default is `delay2`, override with
  `--delay-endpoint delay` if needed.
- The shared MQTT broker credential is embedded in the official app bundle; the toolkit
  uses the same shared `device2` credential as its default in `rheidon/cloud.py`
  (override with `RHEIDON_MQTT_USERNAME`/`RHEIDON_MQTT_PASSWORD`). The MQTT feed is
  read-only subscription in the app, and all control commands here go through REST.

## 3. Reference procedure: site steps (LAN/OCPP-first)

Run everything from the extracted kit directory.

### A. Check model / OCPP entry in the official app

Record the raw model string (`WB500-11K`, `WB500-11K-Plus`, `WB500-11K-D`/`-E`/`-F`) and
whether the app shows **OCPP Settings / External management** in device settings. The
menu appears on newer revisions (models containing `Plus`/`PC`/`TEST` or the `-D/-E/-F`
list). Plain `WB500-11K` may not show it.

### B. Network baseline (safe, read-only, no port scan)

```bash
python3 rheidon_toolkit.py probe --out evidence/site1
```

Checks interfaces/routes/neighbors, ping sweep of the local `/24` slice, mDNS/SSDP,
SoftAP provisioning at `192.168.4.1` (only `/status` and `/scan`), and cloud DNS/TCP
reachability. **No TCP port scan is done by default**; `--scan-ports` / `--ports` is
explicit opt-in and should not be used on the charger.

Writes `evidence/site1/probe.json`, `probe.md`, and a redacted
`evidence/site1-redacted.zip`. Every evidence command does this; `--no-pack` skips it,
`--redact-ips` also masks private IPv4 host octets.

### C. Start the local OCPP listener

Use the laptop's LAN IPv4 address (Ethernet address if both Ethernet/Wi-Fi are up):

```bash
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 --out evidence/site1
```

It accepts a charge-point WebSocket on any path, answers OCPP 1.6J
Boot/Heartbeat/Status/Authorize/Start/Stop/MeterValues/DataTransfer, and logs every
message. **It sends no state-changing command unless you pass `--yes` with
`--set-current`, `--remote-start`, or `--remote-stop`.**

### D. Configure OCPP in the app

In **OCPP Settings / External management**:

1. Server URL: `ws://<laptop-ip>:9000/ocpp` (plain `ws://`, no auth first).
2. Leave username/password empty initially.
3. Save and enable external control. Expect `Connected` in the app and
   `BootNotification` / `StatusNotification` / `Heartbeat` in the listener.
4. If it refuses to enable or rejects commands, try the **dummy card / free charging**
   toggle and retry.

### E. Read-only interrogation

```bash
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --get-config ChargePointSerialNumber,ChargePointModel,FirmwareVersion,ChargePointMaxCurrent,SupportedFeatureProfiles,HeartbeatInterval,MeterValueSampleInterval \
  --out evidence/site1
```

### F. Optional control verification (only after E works)

These change charger state. Keep the vehicle/load safe, start at 6 A, and be ready to
stop. Currents outside 6–16 A are refused without `--force-current`; `--yes` is required.

```bash
# current limit 6 A via SetChargingProfile (TxDefaultProfile)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --set-current 6 --connector 1 --out evidence/site1

# remote start with a test idTag (plus limit)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --set-current 6 --remote-start TESTTAG --connector 1 --out evidence/site1

# remote stop (use --transaction-id if known; otherwise stops after the next
# StartTransaction seen in the same session)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --remote-stop --transaction-id <id> --out evidence/site1
```

Afterwards disable external control in the app (or leave it pointed at the laptop/HA
host) and confirm normal app/screen control works again.

## 4. If OCPP is unavailable or does not connect (this unit)

1. **Cloud fallback (active path)**: use section 2 above. Static reference is in
   `docs/findings.md` section 4; HA plan is in `docs/ha-plan.md`.
2. **Router-level passive observation** (needs router/admin or mirror access; no
   port-scanning of the charger): capture outbound traffic while the charger boots/
   charges, e.g. on OpenWrt:
   `tcpdump -ni br-lan -s0 -w /tmp/charger-lan.pcap host <charger-ip>`.
   Look for DNS/SNI to cloud hosts (`api.rheidon-tech.com`, `mqtt.rheidon-tech.com`) and
   any LAN traffic.
3. **BLE A002 (deferred)**: the kit still includes `ble scan/probe/control` from the
   earlier phase (`bleak` required for `bleak` backend, or `--backend bluetoothctl` for
   scanning). Use only if cloud is unacceptable and a Bluetooth scan path becomes
   available; see `docs/findings.md` section 2.2.

## 5. Package evidence to bring back

Raw evidence can contain serials, deviceNo, RFID idTag, SSID and MAC/IP addresses.
Commands write a redacted sibling zip automatically; run this after the final command to
make sure every file is included:

```bash
python3 rheidon_toolkit.py evidence pack evidence/site1 --out evidence/site1-redacted.zip
# add --redact-ips to also mask private IPv4 host octets
```

Return `evidence/site1-redacted.zip` (and router captures only if you intend to share
them). If you already have the earlier `evidence/probe-20261217-173732/probe.json` from
the first probe run, include that too.

## Safety and trust notes

- Do not port-scan the charger; the default `probe` does not.
- `ocpp listen` is read-only unless `--yes` is combined with a state-changing flag.
- `ble probe` is read-only apart from `C309` ACKs and opt-in `--query-firmware` /
  `--sync-time`; `ble control` requires `--yes` and limits current to 6–16 A.
- `cloud control` requires `--yes`, limits current to 6–16 A and delay to 0–720 minutes.
  `cloud probe`/`cloud control` strip tokens/passwords from evidence output; the
  evidence packer also redacts device/user identifiers and MQTT topic ids.
- Do not use the APKPure build referenced in `docs/provenance.md` to log into a real
  Rheidon account; it has a generic self-signed certificate and is only for offline
  protocol analysis. This kit does not include that APK.
- Only send commands to a charger you own or are authorised to test.

## Package contents

```
README.md                  overview, findings summary, quick commands
INSTRUCTIONS.md            this file
requirements.txt           bleak (BLE only; probe/OCPP/cloud are stdlib)
rheidon_toolkit.py         CLI launcher
rheidon/                   cloud client, OCPP listener, network probe, A002 codec, BLE, redaction, CLI
tests/                     offline unit tests (cloud, OCPP, probe/redaction, A002)
docs/
  findings.md              protocol map and static-analysis evidence
  provenance.md            APK hashes and signing certificate
  field-runbook.md         detailed field procedure (cloud fallback + OCPP reference)
  ha-plan.md               planned Home Assistant integration
```

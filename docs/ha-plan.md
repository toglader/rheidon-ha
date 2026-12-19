# Home Assistant integration plan (after field verification)

> **Implemented:** a custom component now lives at
> [`../custom_components/rheidon/`](../custom_components/rheidon/) (cloud REST polling,
> config flow, sensor/binary_sensor/number/select/switch/button entities). It is built from
> the 2026-12-19 live cloud-probe payloads; the control command endpoints are still
> live-unverified (see the README).

Field result: this unit is a plain **`WB500-11K`**. The official Rheidon+ app exposes no
OCPP / External management setting, and a local OCPP listener received zero connections.
**The local OCPP CSMS path is therefore ruled out for this charger.**

Remaining options, in recommended order given the local-first preference:

1. **Cloud REST + MQTT fallback** — immediately usable without new hardware or BLE; needs
   internet and the official Rheidon account.
2. **Router-side passive observation / redirection** — optional local investigation if
   router admin or mirror access is available; might reveal or redirect charger traffic,
   but does not by itself give a clean local protocol.
3. **BLE A002 local fallback (deferred)** — fully local if a usable Bluetooth path is
   available (ESPHome Bluetooth Proxy / HA host adapter); earlier field attempt could not
   run a BLE scan.

## 1. Cloud fallback (active path for the WB500-11K)

### Transport (mapped from the official app 2.1.7 bundle)

- Base REST URL: `https://api.rheidon-tech.com`, prefix `/app-api`.
- Log in with the official app account: `POST /app-api/user/login` JSON
  `{loginType:"PHONE_EMAIL", userName:"<email>", password:"..."}`. The unwrapped response
  `data.token` is the bearer token; `data.userInfo` has the numeric user id.
- REST envelope is `{code, data, success?, msg?}`; success codes are `"200"` and
  `"20001"` (or `success: true`). Send `Authorization: Bearer <token>`.
- Live updates: MQTT over WebSocket `wxs://mqtt.rheidon-tech.com/mqtt` (toolkit uses
  `wss://mqtt.rheidon-tech.com/mqtt`, path `/mqtt`, subprotocol `mqtt`, MQTT 3.1.1).
  The app bundle embeds a shared broker username/password (`device2`) and uses `mqttjs_*`
  client ids; treat that as a public/shared app credential and keep it out of logs/evidence.
  The app only subscribes (QoS 0); commands are REST POSTs.
- Per-device MQTT topics use the 8-char `deviceNo` suffix:
  `/dev/app/`, `/dev/meter/`, `/dev/changeModeType/`, `/dev/chargeCurrent/`,
  `/dev/progress/`, `/dev/antiTheftStatus/`, `/dev/lockStatus/`, `/dev/notice/`,
  `/dev/error/`, `/dev/net/`, `/dev/refresh/`, `/dev/selfCheck/`, `/dev/pvEnabled/`,
  `/dev/ac500/`, `/dev/ac500IsOnline/`, plus `/user/<userId>/notify`.
- Payload parsing: JSON with bare 16+ digit integers quoted to strings before parsing;
  observed fields include `deviceNo`, `electricity`/`P2`/`P3`, `electricQuantity`,
  `power`/`P2`/`P3`, `voltage`/`P2`/`P3`, `modeType`, `chargeCurrent`, `progress`, `online`.

### REST calls observed in the bundle

- Device detail: `GET /app-api/rt/rt-device-bind-user/detail?deviceNo=...` or `?id=...`
- Device list: `GET /app-api/rt/rt-device-bind-user/list2` / `list`
- Charge current: `POST /app-api/rt/rt-device/set/charge/current`
  (`{devId, chargeCurrent}`; 11K app range 6–16 A, or up to `maxCurrent`)
- Charge mode: `POST /app-api/rt/rt-device/set/charge/modeType`
  (`{devId, modeType}`; `ECO`, `MAX`, `Manual`, `Plug Now`)
- Delay: `POST /app-api/rt/rt-device/set/charge/delay` or `delay2`
  (`{devId, chargingMode, chargingYcModeTime}`; time in minutes 0–720,
  `chargingMode=0` if minutes > 0 else `3`)
- Start: `POST /app-api/rt/rt-device/start/charging` (`{devId}`)
- Stop: `POST /app-api/rt/rt-device/end/charging` (`{devId}`)
- Plug-now: `POST /app-api/rt/rt-device/editPlugNow` (`{devId, plugNow: 0|1}`)
- Charge records: `/app-api/rt/rt-device-charge-record/...`
- BLE reporting endpoints are not needed for cloud-only integration.

### Verification procedure with toolkit 1.0.0

Use the official Play/vendor app account credentials (environment variables preferred):

```bash
export RHEIDON_USERNAME='you@example.com'
export RHEIDON_PASSWORD='...'

python3 rheidon_toolkit.py cloud probe --out evidence/cloud1
python3 rheidon_toolkit.py cloud mqtt --device-no <deviceNo> --duration 30 --out evidence/cloud-mqtt
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes --set-current 6 --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes --stop --out evidence/cloud-control
```

`cloud probe` writes `cloud-probe.json/.md` with sanitized login data, device list/detail,
and MQTT captures; `cloud control` requires `--yes`, limits current to 6–16 A, and
re-fetches detail afterwards. This field run will confirm real payload shapes and which
delay endpoint the charger accepts.

### Proposed HA integration shape

- **Config flow:** username/password (official Rheidon account) or token, device
  selection by `deviceNo`; store token securely; re-login on 401/expiry.
- **Coordinator:** **REST polling is the primary path** (the `detail` endpoint returns the
  full device state in one call and works while idle — the 2026-12-19 capture saw zero
  MQTT messages in 10 s while idle). Poll `detail` every 30–60 s. MQTT-over-WebSocket is
  an optional later enhancement for faster push updates (it connected/subscribed cleanly
  but only appears to push on state changes / while charging).
- **Confirmed entities (live-verified field names in parentheses, model `WB500-11K-C-EU`, 3-phase, 16 A):**
  - binary_sensor: `online` (online/offline), `charging` (`status == 2`), `fault` (`errCode`/`faultType` set)
  - sensor: total power `power` (kW → W), per-phase `powerP2`/`powerP3`; per-phase voltage `voltage`/`voltageP2`/`voltageP3` (V); total energy `electricQuantity` (kWh, state_class total_increasing); current limit `chargeCurrent` (A) + `maxCurrent`; `progress` (%); `status`; `chargingState`; `modeType`; `devVersion`; `ipaddress`/`netmask`; `temperatureStatus`; `lockGunStatus`/`lockStatus`
  - number: charge current limit (`chargeCurrent`, 6–16 A) → `set/charge/current`
  - select: charge mode (`modeType`: `ECO`/`MAX`/`Manual`/`Plug Now`) → `set/charge/modeType`
  - switch: `plugNow` → `editPlugNow`
  - button: `start_charging` → `start/charging`, `stop_charging` → `end/charging`
  - number/datetime (later): delayed charging `chargingYcModeTime` (0–720 min) → `set/charge/delay2` (fallback `delay`)
- **Still to verify before shipping v1:** command endpoints against the live charger
  (none sent yet), token lifetime/refresh, delay endpoint (`delay` vs `delay2`), and MQTT
  payload shapes during an active charge.

Use the official Play/vendor app for account credentials, never the APKPure XAPK.

## 2. Router-side observation / redirection (optional local investigation)

If router admin or port-mirror access is available, capture the charger's traffic while it
boots/charges without scanning the charger:

```bash
tcpdump -ni br-lan -s0 -w /tmp/charger-lan.pcap host <charger-ip>
```

Look for DNS/SNI to `api.rheidon-tech.com`, `mqtt.rheidon-tech.com`, `wss` endpoints, and
whether any LAN-local traffic appears. Router DNS/NAT redirection is a later option only
if a local substitute for those endpoints is practical; it is not needed for the cloud HA
integration.

## 3. BLE A002 local fallback (deferred)

Keep the existing BLE protocol work for a fully local path if cloud is unacceptable and
Bluetooth becomes available:

- ESPHome Bluetooth Proxy or HA host adapter via HA Bluetooth APIs.
- Entities from `C305` telemetry and `C308` status/params; controls on `C306`/`C307`.
- Connection lifecycle: connect -> optional `FF00` PSK auth -> subscribe `C308` then
  `C305` -> optionally sync time -> maintain notifications; ACK `0x92`/`0x95` reports.
- Field blockers to resolve first: BLE adapter/scan availability and `FF00` PSK/auth
  behavior, plus whether whitelist binding blocks `C306`/`C307`.

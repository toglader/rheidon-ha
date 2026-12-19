# Static analysis findings — Rheidon+ 2.1.7 (WB500 11K)

Status: static analysis of the Android XAPK, plus an initial field probe on 2026-12-17.
The OCPP path is **ruled out for this unit**; most protocol details other than the basic
LAN probe remain unverified against a live charger.

Field result (plain `WB500-11K`, 2026-12-17):
- The official app shows **no OCPP / External management settings** for the charger.
- The local OCPP listener (`ws://<laptop-ip>:9000`, `0.0.0.0:9000`) received **zero
  connections / zero OCPP frames**.
- LAN baseline: `10.0.30.0/24`, 12 ping responders, no charger-specific mDNS/SSDP,
  SoftAP `192.168.4.1` unreachable, `api.rheidon-tech.com` reachable on TCP 443.
- Evidence bundle: `evidence/site1-redacted2.zip` (probe + empty OCPP listener output).

This matches the static `supportsOcpp` model gate: plain `WB500-11K` does not match the
`Plus`/`PC`/`TEST`/`-D/-E/-F` allowlist. Remaining options are cloud REST/MQTT fallback,
router-side traffic observation/redirection, and deferred BLE A002.

## 1. App build and architecture

| Item | Value |
| --- | --- |
| Package | `rheidonTech.com` ("Rheidon+") |
| Version | 2.1.7 (versionCode 217) |
| SDK | minSdk 25, targetSdk 36 |
| Artifact | XAPK, base + `config.arm64_v8a` + `config.en` + `config.xxhdpi` |
| Framework | DCloud / uni-app (not Flutter, not React Native) |
| App ID | `__UNI__CF8BE54` |
| Main JS bundle | `assets/apps/__UNI__CF8BE54/www/app-service.js` (~12 MB, minified) |

See `docs/provenance.md` for hashes and signing certificate details.

## 2. Likely control paths for a WB500-11K

### 2.1 OCPP external management — local-network candidate on newer revisions

Newer charger revisions expose an **OCPP external management** screen in the app
(`pages/Configuration/ocppManagement.vue`, `ocppNetworkSecurity.vue`). It configures the
charger to connect **outbound** to a WebSocket server URL you choose, with `ws://` or
`wss://`, optional username/password, and optional TLS client/server certificates. A
laptop or Home Assistant host on the same Ethernet/Wi-Fi LAN can therefore act as the
central system (CSMS) without any open port on the charger and without BLE.

Which models show the menu (`supportsOcpp` in `deviceInfo` page logic):

- model string contains `Plus`, `PC`, or `TEST` (except `PC200-3K6-G2`), or
- exact model in the `-D`/`-E`/`-F` list: `WB500-11K-D`, `WB500-22K-D`, `WB500-7K2-D`,
  `WB500-7K4-D`, `WB500-11K-E`, `WB500-22K-E`, `WB500-7K2-E`, `WB500-7K4-E`,
  `WB500-11K-F`, `WB500-22K-F`, `WB500-7K2-F`, `WB500-7K4-F`, `WB720-22K-B`, plus the
  HC720/HC800/HC820 `-D` variants.
- **Plain `WB500-11K` without a `-D/-E/-F/-Plus` suffix does not match** this gate.
  Field result 2026-12-17: the app has no OCPP entry for this plain `WB500-11K`, and the
  OCPP listener saw no connection. **This unit does not expose OCPP external management
  through the app.**

App cloud endpoints backing the OCPP screen:

| Endpoint | Purpose |
| --- | --- |
| `POST /app-api/rt/rt-device/ocpp/getConfig` | read server URL, `ocppEnable`, connection state (`Connected`), last error, TLS/cert flags |
| `POST /app-api/rt/rt-device/ocpp/setServerUrl` | `devId`, `serverUrl` (`ws://` or `wss://`), `userAccount`, `loginPassword` |
| `POST /app-api/rt/rt-device/ocpp/setEnable` | enable/disable external OCPP control |
| `POST /app-api/rt/rt-device/ocpp/setFreeCharging` | "dummy card"/free-charging toggle (`ocppFreeChargingEnable`) |
| `POST /app-api/rt/rt-device/ocpp/setTlsSecurity` | `useCaBundle`, `skipCommonNameCheck`, `skipServerCertificateVerify`, `useCustomServerCertificate` |
| `POST .../ocpp/set|clearServerCertificate`, `set|clearClientCertificate`, `set|clearClientKey` | PEM server/client cert/key for `wss://` / mTLS |

The URL builder accepts a raw URL, or host + path with an optional "append deviceNo"
toggle that appends `/<deviceNo>` to the path. The OCPP version is not named in the app
bundle; the firmware most likely speaks OCPP 1.6J — confirm from the first
`BootNotification`/`GetConfiguration` exchange with `rheidon_toolkit.py ocpp listen`.

When external control is enabled, the app's own description contrasts "controlled via
OCPP" with "locally managed via Rheidon+ App". Test whether cloud/app control remains
available or is superseded while OCPP is on. Also check whether remote start needs the
`ocppFreeChargingEnable` ("dummy card") toggle: the gateway accepts any `idTag` in
`Authorize`, but the charger may still require free-charging/card authorization locally.

### 2.2 BLE A002 — local fallback (deferred)

The device list page (`pages/deviceHome/myDevices.vue`) routes models containing `-11K-`,
`-7K2-`, `-7K4-`, `-3K6-`, or `-22K-` (WB500 family, HC800/HC820, PC200 Pro, etc.) to
`pages/deviceHome/productPro.vue` (unless there is no `id`, in which case it goes to
`pages/deviceHome/product.vue`, which uses the shared BLE coordinator). Both pages use the
same BLE service `A002` (constants `PC200_PRO_*`). The older `FFF0` DP protocol in
`pages/deviceHome/bleProduct.vue` is for PC100/PC280 models and explicitly excludes names
containing `-Pro-`, `WB`, or `HC`.

The BLE scanner accepts device names beginning with `PC1`, `PC2`, `WB500`, `HC800`, `HC820`,
`HC720`, or `AC550`. The app derives the charger's `deviceNo` as the **last 8 characters** of
the BLE device name and the model as the preceding part (separator `-`). Expect a name like
`WB500-11K-XXXXXXXX` or `WB500-11K-Plus-XXXXXXXX` — confirm at the site.

The BLE command functions in `productPro.vue` write frames directly to GATT characteristics
and do not gate on cloud login. Cloud calls in that page (`rt-ble-device/add`,
`rt-device/ble/changeState`, `rt-device-bind-user/detail`) are fire-and-forget reporting /
UI hydration; errors are caught. **Working hypothesis: BLE local control works without cloud
or an account, once the charger is not locked by a whitelist binding.** Verify in field.

### 2.3 Wi-Fi station (LAN/Internet) — cloud REST + MQTT

The app's cloud base URL is `https://api.rheidon-tech.com` with prefix `/app-api`.
Commands go through REST; the app also connects to an MQTT broker over WebSocket for
live updates (subscriptions only — no `.publish` calls were found in the app bundle):

- `wxs://mqtt.rheidon-tech.com/mqtt` — bundled mqtt.js client, protocol version 4, with
  a shared hardcoded `username`/`password` embedded in the app and a random `mqttjs_*`
  client id (`MQTT_CONNECT_OPTIONS`, module `f868`). Do not treat that embedded credential
  as a secret; it is shared by all app installs.
- Topics observed: `/dev/app/<deviceNo>`, `/dev/meter/<deviceNo>`,
  `/dev/changeModeType/<deviceNo>`, `/dev/chargeCurrent/<deviceNo>`,
  `/dev/net/<deviceNo>`, `/dev/refresh/<deviceNo>`, `/dev/selfCheck/<deviceNo>`,
  `/dev/notice/<deviceNo>`, `/dev/error/<deviceNo>`, `/dev/lockStatus/<deviceNo>`,
  `/dev/antiTheftStatus/<deviceNo>`, `/dev/pvEnabled/<deviceNo>`,
  `/dev/progress/<deviceNo>`, `/dev/ac500/<deviceNo>`, `/dev/ac500IsOnline/<deviceNo>`,
  `/user/<userId>/notify`, plus `.../notify` notifications.
- `wss://zbphp.zhongbenzx.com/socket/` is defined as `WEBSOCKET` in the config module,
  but no active use was found elsewhere in the bundle; the MQTT client is the live
  update channel.

No LAN discovery (mDNS/SSDP/UDP broadcast/HTTP on the charger IP) was found in the JS
bundle for the WB500 station interface. This matches the user's probe/nmap result (no
open TCP ports on the charger's Wi-Fi interface). Public WB500 specifications list a
2.4 GHz Wi-Fi module only (no wired Ethernet port), so an "Ethernet/local-network" path
means putting the laptop/HA host on the same LAN, not plugging into the charger.

### 2.4 Wi-Fi AP provisioning at `192.168.4.1` — provisioning only

The app can talk to a charger-hosted SoftAP at `http://192.168.4.1`:

| Request | Body | Observed reply expected by app |
| --- | --- | --- |
| `GET /scan` | – | JSON `{"status":"success","networks":[{"ssid":"..."}]}` |
| `POST /wifi` | `{"ssid":"...","password":"..."}` | plain text `WiFi credentials received!` |
| `GET /status` | – | plain text containing `WiFi connected`, e.g. `Device ID: <deviceNo>` |
| `POST /confirm` | `{"confirmation":"OK"}` | plain text `Switched to STA mode` |

This is a setup flow (join charger AP → send home Wi-Fi credentials → charger switches to
STA mode). It is not a charging-control API. Still worth probing `/scan` and `/status` if
the laptop ever sees `192.168.4.1` reachable.

### 2.5 Newer BLE provisioning / whitelist service `FF00`

Service `FF00` (`FF01` write, `FF02` notify, `FF03` control) carries JSON provisioning
commands in newer firmware:

- `{"cmd":"scan_wifi"}`, `{"cmd":"wifi_connect","w":ssid,"p":pwd}` (newer) or
  `{"ssid":...,"pwd":...}` (older page), `{"cmd":"wifi_status"}`,
  `{"cmd":"wifi_saved_list"}`, `{"cmd":"wifi_delete","ssid":...}`,
  `{"cmd":"wifi_disconnect","ssid":...}`, `{"cmd":"ip_config_get"}`,
  `{"cmd":"ip_config_set",...}`.
- **PSK auth**: the app sends `{"cmd":"auth","key":"rheidontech"}` to `FF01` and waits for
  `{"type":"auth","status":1}` on `FF02`.
- **Ready notification**: on subscribing to `FF02`, the charger emits a JSON notification
  such as `{"status":0,"message":"Ready","auth":"psk"}` (or a `proto` number >= 2). If the
  notification requires PSK, the app authenticates before using `A002`.
- **Whitelist binding**: writing raw `WL\x01` (bind) / `WL\x00` (unbind) to `FF03`; writing
  `WL\x03` to `FF02` queries status; the reply on `FF02` is
  `{"type":"whitelist","status":N}` where 0 = unbound, 1 = bound, 5 = bind success,
  6 = unbind success, 7 = bind failed, 8 = unbind failed.
- If `FF00` is absent, the app treats the charger as legacy (no PSK / no auth needed).

## 3. A002 GATT profile

| UUID suffix | Direction | Purpose |
| --- | --- | --- |
| `A002` | service | Charger control/config/telemetry service |
| `C305` | notify | Realtime telemetry (`0x81` frames, 12/22/32 bytes) |
| `C306` | write | Control commands (start/stop charging) |
| `C307` | write | Config commands (current, mode, delay, time, version, plug-now) |
| `C308` | notify | Status / parameter / config-response / OTA frames (`0x92`,`0x95`,`0x94`,`0xE0`, also `0x81` handled) |
| `C309` | write | Confirmation ACK for sequenced reports |
| `E001`/`E002`/`E003` | write/write/notify | OTA control / data / status |

App connection sequence (`productPro.vue`):

1. Connect GATT; negotiate ATT MTU (tries 256, 128, 64, 32, 23; falls back to 23).
2. If `FF00` service exists: subscribe `FF02`, find `FF01` write characteristic, wait for
   `Ready` JSON (up to 14 s); if PSK is indicated send the auth JSON and wait for
   `{"type":"auth","status":1}` (up to 14 s). Otherwise legacy mode.
3. Subscribe `C308`, wait 2.5 s, subscribe `C305` (the shared BLE coordinator subscribes
   `C305` directly). Wait 200 ms.
4. Send `syncTime` config command `[0x05, unixSecondsLocal LE32, checksum]` where
   `unixSecondsLocal = floor(now/1000) + local UTC offset in seconds` (i.e. local wall-clock
   epoch, not true UTC epoch). This writes the charger clock — the field toolkit makes it
   opt-in.
5. Optionally query firmware version `[0x04, checksum]` on `C307`.

### 3.1 Checksum

All A002 frames end with an 8-bit additive checksum: `sum(payload bytes) & 0xFF`.

### 3.2 Command frames

Write to **`C307`** (config):

| Payload (before checksum) | Meaning |
| --- | --- |
| `01 <amps>` | Set charge current limit (amps, integer). For 11K models the app clamps slider to 6–16 A. |
| `02 <mode>` | Charge mode: `0` Plug Now, `1` ECO, `2` MAX, `3` Manual |
| `03 <h> <m> <s>` | Delay charging (0–23 h, 0–59 m, 0–59 s); app cancels by sending `03 00 00 00` |
| `04` | Query firmware version |
| `05 <u32 LE>` | Sync time (local epoch seconds) |
| `06 <0|1>` | "Plug now" enable (即插即充) |

Write to **`C306`** (control):

| Payload (before checksum) | Meaning |
| --- | --- |
| `01 <amps> 00 00` | Start charging at `amps` A |
| `02` | Stop charging |

Cancel delay + start (app behavior): send `03 00 00 00` on `C307`, wait 200 ms, then send
the start-charging frame on `C306`.

Write to **`C309`** (ACK for sequenced reports from `C308`):

```
FF <seq_lo> <seq_hi> <report_type> <checksum>
```

where `report_type` is the first byte of the report (`0x92`, `0x95`, or `0xE0`).

### 3.3 Telemetry frame `0x81` (notify `C305`, also parsed from `C308`)

Minimum 12 bytes for phase 1; 22 bytes when phase 2 is present; 32 bytes when phase 3 is
present. Byte 1 is not used by the app.

| Offset | Type | Scale | Meaning |
| --- | --- | --- | --- |
| 0 | u8 | – | `0x81` |
| 2–3 | u16 LE | ×0.1 | Phase 1 voltage (V) |
| 4–5 | u16 LE | ×0.01 | Phase 1 current (A) |
| 6–7 | u16 LE | ×0.001 | Phase 1 power (kW) |
| 8–11 | u32 LE | ×0.001 | Phase 1 energy (kWh) |
| 12–13 / 14–15 / 16–17 / 18–21 | u16 / u16 / u16 / u32 LE | same scales | Phase 2 voltage / current / power / energy |
| 22–23 / 24–25 / 26–27 / 28–31 | u16 / u16 / u16 / u32 LE | same scales | Phase 3 voltage / current / power / energy |

No checksum is verified by the app for `0x81`.

### 3.4 Status report `0x92` (OCPP-like, 8 bytes, on `C308`)

```
92 <seq_lo> <seq_hi> <len> <status> <err_lo> <err_hi> <checksum>
```

Checksum covers first 7 bytes. Sequence numbers are 16-bit wrapping; duplicate/old sequences
are only ACKed.

| `status` | OCPP name | App `devInfo.status` |
| --- | --- | --- |
| 0 | Available | 1 (standby) |
| 1 | Preparing | 3 (abnormal / not charging) |
| 2 | Charging | 2 (charging) |
| 8 | Faulted | 4 (fault) |
| 9 | Stopped | 5 (stopped, app disconnects after 1.5 s) |

Error codes seen in app: `0` no error, `1501`, `1502`, `1103`, `1306`, `2807`, `2608`, `2409`,
`2410`, `2011`, `2712`, `2913`, `2917`.

### 3.5 Parameter report `0x95` (on `C308`)

```
95 <seq_lo> <seq_hi> <len> <param_id> <data...> <checksum>
```

Checksum covers all bytes except the last. `<len>` = 1 + data length (app slices
`data = frame[5 : 5 + len - 1]`). Parameter IDs decoded by the app:

| ID | Meaning | Data |
| --- | --- | --- |
| 1 | Charge mode | u8 (0–3) |
| 2 | Charge current setting | u16 LE ×0.01 A |
| 3 | Screen sensor state | u8 0/1 |
| 4 | Light accessory present | u8 0/1 |
| 5 | Light sensor state | u8 0/1 |
| 6 | AC500 paired | u8 0/1 |
| 7 | AC500 PV enabled | u8 0/1 |
| 8 | RFID/card list | count u8 + count × 4-byte card IDs |
| 9 | Charging records | count u8 + count × 13-byte records: index u8, start u32 LE, end u32 LE, energyWh u32 LE (UTC epoch seconds) |
| 10 | Cable max current | u16 LE ×0.01 A |
| 11 | Home max current | u16 LE ×0.01 A |
| 12 | Delay charging time | h u8, m u8, s u8 |
| 13 | Firmware version | UTF-8 string |
| 14 | Product model | UTF-8 string |
| 15 | Charging duration | h u8, m u8, s u8 |
| 16 | Plug-now enable | u8 0/1 |

### 3.6 Config command response `0x94` (7 bytes, on `C308`)

```
94 <data_len> <char_id> <cmd> <status> <error> <checksum>
```

`status == 0` means success. `error`: 0 none, 1 parameter error, 5 unknown command,
6 CRC/checksum failure. `cmd` matches the config command code (4, 5, 6, …).

### 3.7 OTA status `0xE0` (8 bytes, on `C308`/`E003`)

```
E0 <seq_lo> <seq_hi> <unused> <status> <progress_pct> <error> <checksum>
```

Status: 0 idle, 1 receiving data, 2 writing/flashing, 3 done, 4 failed. Not needed for
normal control.

## 4. Cloud API (active fallback; requires the official app account)

Base URL: `https://api.rheidon-tech.com`, REST prefix `/app-api`, requests authenticated
with `Authorization: Bearer <token>` after `/app-api/user/login`. Live updates come from
MQTT-over-WebSocket `wxs://mqtt.rheidon-tech.com/mqtt` using the app's shared embedded
broker credential (subscribe-only in the app; commands are REST POSTs).

### 4.1 REST envelope, login, and headers

- HTTP client base URL is `https://api.rheidon-tech.com` (`52a2` config module), with
  `Authorization: Bearer <token>` attached by the request interceptor (`716b`).
- Endpoints return HTTP 200 with a JSON envelope `{code, data, msg?, success?}`. The
  client wrapper (`0ded`) treats `code` `"200"` or `"20001"`, or `success: true`, as
  success and resolves with the unwrapped `data` field; a non-200 HTTP status (401 logs
  the app out) is an error. Toolkit checks the same codes.
- Login: `POST /app-api/user/login` with JSON
  `{loginType: "PHONE_EMAIL", userName: "<email>", password: "<password>"}`. The response
  `data` contains `token` (stored as `USER_TOKEN` and used as the bearer token) and a
  `userInfo` object with the numeric user id (`userInfo.id`, used for
  `/user/<id>/notify`). Exact token lifetime/refresh behaviour is still unverified.

### 4.2 Device state and commands

Endpoint payloads observed in the bundle (the app calls `GET` with query params for read
endpoints and JSON `POST` for writes; `devId` is the command identifier, `deviceNo` is the
8-char device id / MQTT topic suffix, and `id` is the bind-record id):

- Device detail: `GET /app-api/rt/rt-device-bind-user/detail?deviceNo=...` or `?id=...`
  (some pages also query `devId`). Fields consumed by the UI include `id`, `devId`,
  `deviceNo`, `devName`, `deviceModel`, `online` (1 = online), `status`
  (`2` = charging; `1` = idle/connected in UI checks), `power`/`powerP2`/`powerP3`,
  `electricity`/`electricityP2`/`electricityP3`, `electricQuantity`, `voltage`/`P2`/`P3`,
  `chargeCurrent`, `maxCurrent`, `modeType`, `chargingMode`, `chargingYcModeStatus`,
  `chargingYcModeTime`, `plugNow`, `progress`, `errCode`, `errContent`/`errMessage`
  equivalents, `workPhase` (`A`/`B`/`C`/`ABC`), `chargeStartTime`, firmware fields.
- Device list: `GET /app-api/rt/rt-device-bind-user/list2` (main device page) and
  `GET /app-api/rt/rt-device-bind-user/list` (legacy/Pro page); each returns an array of
  records with the same device fields. `shareList` lists shared devices.
- Charge current: `POST /app-api/rt/rt-device/set/charge/current` with
  `{devId, chargeCurrent}`; UI range is 6 A to `maxCurrent` (`maxCurrent` if present,
  else 16 A for `11K`/`3K` models, 32 A otherwise). Response includes `chargeCurrent`.
- Charge mode: `POST /app-api/rt/rt-device/set/charge/modeType` with `{devId, modeType}`;
  mode strings seen in the UI are `ECO`, `MAX`, `Manual`, and `Plug Now`.
- Delay: `POST /app-api/rt/rt-device/set/charge/delay` (Pro.vue) and
  `POST /app-api/rt/rt-device/set/charge/delay2` (product.vue) with
  `{devId, chargingMode, chargingYcModeTime}`. `chargingYcModeTime` is minutes (UI max
  720, i.e. 12 h; 0 disables delay) and `chargingMode` is `0` when the delay time is > 0,
  else `3`. Which endpoint the charger firmware expects is unverified live.
- Start: `POST /app-api/rt/rt-device/start/charging` with `{devId}`; hold variant
  `/start/charging/hold`.
- Stop: `POST /app-api/rt/rt-device/end/charging` with `{devId}`.
- Plug-now: `POST /app-api/rt/rt-device/editPlugNow` with `{devId, plugNow: 0|1}`.
- Other observed endpoints: `setWorkPhase` (`{devId, workPhase}`),
  `/rt-device-charging-plan/hasChargingPlan` (`{devId}`), charge records
  `/app-api/rt/rt-device-charge-record/...`, OCPP config endpoints (section 2.1),
  `/rt-device-bind-user/check/dev` (provisioning), and BLE reporting
  `/rt-device/ble/changeState`, `/rt-ble-device/add`, `/rt-ble-device/addChargingRecond`.

#### 4.2.1 Live-verified payloads (cloud probe 2026-12-19, account `tomi…@gmail.com`)

Login (`POST /app-api/user/login`) succeeded and returned top-level keys
`token`, `userInfo`, `bindMobile`, `openId`, `source`, `invitationCode`. `userInfo`
contains `userId`, `account`, `email`, `mobile`, `nickName`, `name`, `avatar`, `saType`,
`permissions`, `roleCodes`, `roleList`, `adminFlag`, … (note: the API also returns a
`password` field, which the toolkit redacts). The bearer token is `data.token`.

The charger is **`WB500-11K-C-EU`**, 3-phase (`phase: 3`), max current 16 A, firmware
`devVersion: 2.2.0.2.2.3`. Live `detail` values confirmed (idle/plugged, not charging):
`online: true` (boolean, not 1/0), `status: 1` (idle), `power`/`powerP2`/`powerP3: 0.0`,
`voltage: 236.6 / P2 237.7 / P3 238.0` (V), `electricQuantity: 2.96` (kWh total),
`electricity`/`P2`/`P3: 0.0` (per-phase kWh; note the `list2` endpoint returns total kWh in
`electricity` while `detail` returns it in `electricQuantity` — the two endpoints name the
aggregate differently), `chargeCurrent: 16`, `maxCurrent: 16`, `modeType: "Plug Now"`,
`chargingMode: 3`, `chargingYcModeStatus: 0`, `chargingYcModeTime: 0.0`, `plugNow: 1`,
`progress: 0`, `chargingState: 0`, `isUsing: 0`, `timeZone: "Europe/Helsinki"`,
`ipaddress: 10.0.30.167`, `netmask: 255.255.255.0`, `pvMode: "BoostPV"`, `pvEnabled: 0`,
`iso15118Enable: 0`, `lastReportTime`, `chargeStartTime`/`chargeEndTime` (last session),
`errCode: null`, `faultType: null`, `lockGunStatus: 0`, `temperatureStatus: 0`.
The bind record also exposes `id` (snowflake), `bleId`, `parentId`, and `longitude`/
`latitude` (both a Beijing default `116.397477, 39.908692`, not the real site).

### 4.3 MQTT-over-WebSocket live feed

- The app connects with mqtt.js over WebSocket: URL
  `wxs://mqtt.rheidon-tech.com/mqtt` (toolkit uses `wss://mqtt.rheidon-tech.com/mqtt`,
  path `/mqtt`, WebSocket subprotocol `mqtt`), MQTT protocol version 4 (3.1.1), clean
  session default, keepalive 3 s, reconnect period 1 s, client id
  `mqttjs_<8 random hex>`, shared embedded username `device2` and password (module
  `f868`; treat as public/shared and redact from evidence).
- The app subscribes (default QoS 0) to per-device topics using `deviceNo` as suffix:
  `/dev/app/<deviceNo>`, `/dev/meter/<deviceNo>`, `/dev/changeModeType/<deviceNo>`,
  `/dev/chargeCurrent/<deviceNo>`, `/dev/progress/<deviceNo>`,
  `/dev/antiTheftStatus/<deviceNo>`, `/dev/lockStatus/<deviceNo>`,
  `/dev/notice/<deviceNo>`, `/dev/error/<deviceNo>`, `/dev/net/<deviceNo>`,
  `/dev/refresh/<deviceNo>`, `/dev/selfCheck/<deviceNo>`, `/dev/pvEnabled/<deviceNo>`,
  `/dev/ac500/<deviceNo>`, `/dev/ac500IsOnline/<deviceNo>`, plus
  `/user/<userId>/notify` once the login user id is known. No MQTT `.publish` calls were
  found; commands are REST POSTs.
- Incoming payloads are JSON. Before `JSON.parse`, the app quotes any bare integer with
  16+ digits (regex on values) so 64-bit ids survive as strings. Topic dispatch is by
  substring, e.g. `/dev/meter` updates `electricity`/`P2`/`P3`, `electricQuantity`,
  `power`/`P2`/`P3`, `voltage`/`P2`/`P3`; `/dev/app` refreshes device state/online;
  `/dev/changeModeType` carries `modeType`; `/dev/chargeCurrent` carries `chargeCurrent`;
  `/dev/progress` carries `progress`; `/dev/lockStatus` carries `lockStatus`
  (`lockSuccess`/`lockFail`); `/dev/antiTheftStatus` carries `antiTheftStatus`;
  `/dev/notice` carries `context`; `/dev/net` and `/dev/selfCheck` carry network/self-check
  payloads. Exact live payload shapes and whether the WB500-11K publishes all topics are
  still unverified.

The cloud API is a fallback because it needs account credentials and internet; the user's
preference is local control. Use the official app account, never the untrusted APKPure
build, if logging in. Toolkit 1.0.0 implements this fallback in `rheidon/cloud.py` with
`cloud probe`, `cloud mqtt`, and guarded `cloud control` commands.

## 5. Open questions / remaining field work

1. ~~What is the charger's raw `deviceModel`, and does the app show OCPP?~~ **Answered
   2026-12-17: plain `WB500-11K`, no OCPP setting, zero listener connections.**
2. [OCPP connection/GetConfiguration/control questions 2–4 are moot for this unit.]
3. **Cloud fallback (active path):** Verify toolkit against the official account:
   login response/token lifetime, device list/detail fields, which delay endpoint works,
   MQTT handshake/live payloads on `/dev/meter/<deviceNo>` and `/dev/app/<deviceNo>`, and
   whether start/stop/current/mode/delay/plug-now REST commands change charger state.
   (Use the official app account; never the APKPure build.)
   - **2026-12-19 field run (`cloud probe`) succeeded** (after a 2026-12-18 credential
     typo returned `Incorrect account or password`): login → `token` + `userInfo.userId`,
     device list (`list2`) + detail captured for **`WB500-11K-C-EU`** (see §4.2.1), and the
     MQTT WebSocket **connected + subscribed** to all `/dev/.../<deviceNo>` topics with
     `connack.return_code 0`. **Zero MQTT messages in a 10 s idle window** — the feed is
     event/charge-driven, not periodic while idle.
   - **Still unverified live:** token lifetime (401/re-login), the `delay` vs `delay2`
     endpoint, the `/dev/meter` and `/dev/app` payload shapes (need a capture while
     actually charging), and whether the REST control commands
     (`set/charge/current|modeType|delay`, `start/charging`, `end/charging`,
     `editPlugNow`) actually change charger state — none have been sent yet.
4. **Router observation:** Is any charger traffic visible at the router/mirror (DNS, TLS
   SNI, cloud REST/MQTT), and are local clients able to reach the charger only outbound?
5. **Deferred BLE questions:** exact advertising name/address, `FF00` PSK requirement,
   `C305`/`C308` flow without cloud, and whether whitelist binding blocks `C306`/`C307`.

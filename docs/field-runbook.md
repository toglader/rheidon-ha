# Field runbook — cloud fallback + OCPP reference (Linux laptop at the charger site)

> **Field result 2026-12-17:** this charger is a plain `WB500-11K`, the official app has no
> OCPP / External management entry, and the OCPP listener received zero connections. OCPP
> is ruled out for this unit. Current field priority is the **cloud REST/MQTT fallback**
> (section 7 below and `docs/ha-plan.md`); the OCPP procedure in sections 3–6 remains for
> reference/other revisions, and BLE A002 stays deferred.

Goal: establish a working control path for the WB500 11K with minimal risk and bring back
a shareable evidence bundle. The charger has **no open TCP ports** — do not port-scan it.
"Ethernet/local-network" means the laptop is on the same router/LAN as the charger (the
WB500 itself has a 2.4 GHz Wi-Fi module only, no wired Ethernet port).

Run everything from the repository root (`rheidon_toolkit.py` directory).

## 0. Prep before leaving

On the Linux laptop:

```bash
cd /home/teg/re-projects/rheidon2ha
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # bleak only for the deferred BLE commands
python3 -m unittest discover -s tests  # should pass
```

The network probe, OCPP listener, and cloud client are **stdlib-only** and work without
installing `bleak`. No Bluetooth adapter is needed for the current plan. For the cloud
path, have the official Rheidon+ app account credentials ready (use environment variables
`RHEIDON_USERNAME` / `RHEIDON_PASSWORD`; never use the untrusted APKPure build to log in).

At the site:

- Connect the laptop by Ethernet to the same router as the charger (Wi-Fi is fine too,
  but Ethernet is more stable and avoids Wi-Fi/BLE contention).
- Disable client isolation / guest-network isolation on the router/AP and allow
  laptop-to-charger traffic on the LAN. If the charger is on a separate VLAN/IoT network
  without client isolation, make sure the laptop is on that same network for the test.
- Open TCP port `9000` (or your chosen port) in the laptop firewall.

## 1. Identify the charger model / OCPP entry in the app

In the official Rheidon+ app, open the charger's device settings and record:

- the raw model string (`WB500-11K`, `WB500-11K-Plus`, `WB500-11K-D`, `-E`, `-F`, …)
- whether a menu labelled **OCPP Settings** / **External management** exists.

The app exposes that menu for models matching `Plus`, `PC`, `TEST`, or the `-D/-E/-F`
lists (e.g. `WB500-11K-D/E/F`, `WB500-11K-Plus`). Plain `WB500-11K` may not show it.
Also record the page wording: "controlled via OCPP" vs "locally managed via Rheidon+
App" and whether there is a **dummy card / free charging** toggle.

If the menu is absent, skip to section 7 (fallbacks) and still collect the network
baseline first.

## 2. Network baseline probe (no port scan by default)

```bash
python3 rheidon_toolkit.py probe --out evidence/site1
```

What it does:

- lists Ethernet/Wi-Fi interfaces, addresses, routes, and the ARP/NDP neighbor table
- ICMP ping sweep of the laptop's local `/24` slice(s) to list hosts (no TCP ports)
- sends mDNS and SSDP discovery queries
- checks the charger SoftAP provisioning address `192.168.4.1` (only if reachable; only
  `GET /status` and `GET /scan`)
- checks cloud DNS/TCP reachability informationally

It writes `evidence/site1/probe.json`, `probe.md`, and a redacted
`evidence/site1-redacted.zip`. `--scan-ports` (or `--ports 80,443,...`) is the only way to
enable TCP connect probing; **do not use it on the charger**. `--no-ping` skips the ping
sweep; `--no-pack` skips the zip; `--redact-ips` also masks private IPv4 host octets.

Note: the earlier probe run (`evidence/probe-20261217-173732`) is on your machine, not
in this workspace — copy back `probe.json`/`probe.md` (or the redacted ZIP) when convenient.

## 3. Start the local OCPP listener (read-only)

Pick the laptop's LAN IPv4 address (from `ip -4 -br addr`; use the Ethernet address if
both interfaces are up). Example: `192.168.1.50`.

```bash
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 --out evidence/site1
```

- Listens for a charge point WebSocket on any path; use URL `ws://<laptop-ip>:9000/ocpp`.
- Any final path segment is recorded as the charge point id; the app's "append deviceNo"
  toggle may turn that into `/ocpp/<deviceNo>` (the evidence packer masks it).
- Responds to OCPP 1.6J `BootNotification` (Accepted), `Heartbeat`, `StatusNotification`,
  `Authorize`, `StartTransaction`, `StopTransaction`, `MeterValues`, `DataTransfer`,
  and logs every message. **No state-changing command is sent by default.**
- `--duration 0` (default) listens until Ctrl-C; `--duration 300` exits by itself.
- On exit/Ctrl-C it writes `ocpp.json`, `ocpp.md`, and a redacted zip.

## 4. Point the charger at the listener from the app

In the app's **OCPP Settings / External management** screen:

1. Server URL: `ws://<laptop-ip>:9000/ocpp` (plain `ws://` first; no TLS/auth initially).
2. Username / password: leave empty for the first connection (or set any values after
   seeing whether the charger sends HTTP Basic auth).
3. Optional "append device number / SN" toggle: any setting works; `/ocpp/<deviceNo>` is
   fine and gets redacted in the evidence zip.
4. Save, then enable **External control / OCPP**.
5. Check the connection state in the app — expect `Connected`.

On the laptop you should see at least:

- `[ocpp] connect cp=... path=/ocpp/...`
- `BootNotification` with `chargePointVendor`, `chargePointModel`, `firmwareVersion`
- `StatusNotification` for connector `1` (e.g. `Available`)
- periodic `Heartbeat` and, when a vehicle is plugged in/charging, `MeterValues` and
  `StartTransaction`/`StopTransaction`.

If the app refuses to enable or the charger drops the connection: record the exact error
shown in the app; try the "dummy card / free charging" toggle (`ocppFreeChargingEnable`)
and retry. If the app shows `Connected` but the laptop logs nothing, confirm the URL/IP,
port, firewall, and that the app isn't adding a path/SN you didn't expect.

## 5. Read-only OCPP interrogation (after section 4 works)

Stop the listener and restart with `GetConfiguration` keys. This does not change charger
state.

```bash
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --get-config ChargePointSerialNumber,ChargePointVendor,ChargePointModel,FirmwareVersion,ChargePointMaxCurrent,NumberOfConnectors,SupportedFeatureProfiles,HeartbeatInterval,MeterValueSampleInterval,AuthorizeRemoteTxRequests \
  --out evidence/site1
```

Record which keys the charger knows and what meter values/measurands it sends. Keep the
app in OCPP mode while testing.

## 6. Optional control verification (only after read-only works)

These commands change charger state. Keep the vehicle/load in a safe state, start with a
low current, and be ready to stop. The 11K app maximum is 16 A; `--set-current` outside
6–16 A is refused without `--force-current`. `--yes` is required for any state-changing
flag.

```bash
# Limit charging current to 6 A via SetChargingProfile (TxDefaultProfile)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --set-current 6 --connector 1 --out evidence/site1

# Remote start with a test idTag (and current limit if the profile command works)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --set-current 6 --remote-start TESTTAG --connector 1 --out evidence/site1

# Remote stop (use --transaction-id if known; otherwise stops after the next
# StartTransaction seen in the same session)
python3 rheidon_toolkit.py ocpp listen --host 0.0.0.0 --port 9000 --duration 300 \
  --yes --remote-stop --transaction-id <id> --out evidence/site1
```

What to observe:

- `SetChargingProfile` reply `status: Accepted` and whether MeterValues current/power
  changes;
- `RemoteStartTransaction` reply `status: Accepted` (or `Rejected`/error — the charger may
  require free-charging/dummy-card or an idTag it accepts);
- `StatusNotification` transitions (`Available` → `Preparing` → `Charging` → `Finishing`/
  `Available`) and `StartTransaction`/`StopTransaction` with `transactionId`.

If the charger accepts commands, revert the current limit and stop charging before
leaving. Afterwards disable **External control / OCPP** in the app (or leave it pointed
at the laptop/HA host if you plan to integrate) and confirm the app/screen controls work
again.

## 7. Cloud fallback (current path on this unit) and other fallbacks

### 7.1 Cloud REST/MQTT procedure

Use the official Rheidon+ account credentials in environment variables:

```bash
export RHEIDON_USERNAME='you@example.com'
export RHEIDON_PASSWORD='...'

# Read-only probe: login (masked in output), device list, device detail,
# 10s of MQTT capture by default (--mqtt-duration 30 for more; 0 to skip).
python3 rheidon_toolkit.py cloud probe --out evidence/cloud1

# Standalone MQTT capture for live topic/payload discovery:
python3 rheidon_toolkit.py cloud mqtt --device-no <deviceNo> \
  --duration 30 --out evidence/cloud-mqtt
```

Review `evidence/cloud1/cloud-probe.json` (and `.md`):
- `auth` / `login_response`: login fields (token is replaced with `<REDACTED>`), user id
- `devices` / `device_details`: raw records from the device list/detail endpoints
- `mqtt.subscribed` and `mqtt.messages`: live topic names and payloads (device/user ids
  masked in `.md`; the zip packer masks them in JSON too)

Then, only with the vehicle/load in a safe state and ready to stop, run guarded control
tests (`--yes` required; current limited to 6–16 A unless `--force-current`; delay minutes
0–720):

```bash
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-current 6 --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-mode Manual --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --start --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --stop --out evidence/cloud-control
```

`cloud control` records the sanitized API responses and a before/after device detail
snapshot. If `/set/charge/delay2` (the default) fails for the delay command, retry with
`--set-delay-min N --delay-endpoint delay` (the app bundle has both variants). Do not log
in with the untrusted APKPure build. See `docs/findings.md` section 4 for the mapped
endpoints, request bodies, envelope format, and MQTT WebSocket details.

> **2026-12-18 field note:** the first `cloud probe` reached the API and the login request
> was processed, but the server returned `Incorrect account or password`, so no device
> list/detail or MQTT was captured (probe stops on login failure). The request is correct —
> this is a credential problem. Before re-running, confirm in the official app:
> - the account you log in with is an **email+password** account (if you registered with a
>   phone number, pass the phone number as `--username`; if you used SMS/WeChat/Google/FB,
>   set a password via the app's "forgot password" flow first);
> - the password has no typos or stray whitespace and matches the app's 6–12 alphanumeric
>   rule (no special characters).

### 7.2 Router-level passive observation (optional)

Requires router/admin or mirror access; do not port-scan the charger. Capture the
charger's outbound traffic on the router or a mirrored switch port while it boots/
charges, e.g. on OpenWrt:

```bash
tcpdump -ni br-lan -s0 -w /tmp/charger-lan.pcap host <charger-ip>
```

Look at DNS queries, TLS SNI (`api.rheidon-tech.com`, `mqtt.rheidon-tech.com`), MQTT
CONNECT, and whether any local/LAN traffic appears. NAT/DNS redirection on the router is
a later option if local interception is required.

### 7.3 BLE A002 (deferred)

The toolkit still contains `ble scan/probe/control` from the earlier phase, but Bluetooth
is out of scope for this visit (no working BLE scan path yet). Do not spend field time on
it unless cloud is unacceptable and Bluetooth becomes available.

## 8. Equipment notes

- Ethernet + Wi-Fi on the same laptop is fine; make sure the URL uses the IP of the
  interface on the charger's LAN and that inbound TCP 9000 is allowed on that interface.
- Many routers block wireless-client-to-client traffic (AP isolation). Wired Ethernet to
  the router and disabling guest/AP isolation avoids this.
- Do not run a Wi-Fi monitor-mode capture unless you have a reason; it is not needed for
  OCPP or the baseline probe.

## 9. Evidence packaging (safe to share)

Raw evidence can contain serials, deviceNo, RFID idTag, SSID and IP/MAC addresses. Each
command writes a redacted sibling ZIP automatically; after the last command run a final
pack so all files are included:

```bash
python3 rheidon_toolkit.py evidence pack evidence/site1 --out evidence/site1-redacted.zip
# add --redact-ips to also mask private IPv4 host octets
```

The packer masks MAC addresses, BLE name serial suffixes, `/ocpp/<id>` path segments,
cloud device/user identifiers (deviceNo, devId, userId, username, email, tokens,
passwords, MQTT topic ids), `cp_id`/`idTag`/serial fields, and optionally private IP host
bits. Bring back `evidence/site1-redacted.zip` (and any router capture only if you intend
to share it; pcaps can contain unrelated LAN metadata).

## Safety

- `ocpp listen` is read-only unless you pass `--yes` with `--set-current`,
  `--remote-start`, or `--remote-stop`.
- `cloud control` requires `--yes`, limits current to 6–16 A unless `--force-current`,
  and limits delay minutes to 0–720. `cloud probe`/`cloud control` strip tokens/passwords
  from output before writing evidence.
- Only send commands to a charger you own or are authorised to test.
- Never log into a real Rheidon account using the APKPure build referenced in
  `docs/provenance.md`; it has a generic self-signed certificate and is for offline
  analysis only.

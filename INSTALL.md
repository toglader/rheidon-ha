# Rheidon WB500-11K → Home Assistant

> ⚠️ **This is a cloud-based integration.** It controls the charger through the official
> Rheidon cloud (`api.rheidon-tech.com`) and requires an internet connection and a Rheidon+
> account. There is no local control on this unit.

This package adds a Rheidon WB500-11K / WB500-11K-C-EU EV charger to Home Assistant
through the official Rheidon+ cloud (REST polling), and bundles the field-verification
toolkit that was used to reverse-engineer and confirm the protocol.

## What's in this package

| Path | What it is |
| --- | --- |
| `custom_components/rheidon/` | The Home Assistant integration (custom component). |
| `rheidon/` + `rheidon_toolkit.py` | Field-verification toolkit (cloud probe/control, OCPP listener, BLE, network probe). |
| `docs/` | Protocol findings, HA plan, field runbook, APK provenance. |
| `tests/` | Offline unit tests (no credentials/network needed). |
| `README.md` / `INSTRUCTIONS.md` | Repo overview and field-kit instructions. |

---

## 1. Install the Home Assistant integration

1. Copy the component into your Home Assistant config directory:

   ```bash
   cp -r custom_components/rheidon <ha-config>/custom_components/
   ```

   (`<ha-config>` is where `configuration.yaml` lives, e.g. `/config` in the
   Home Assistant OS container.)

2. Restart Home Assistant.

3. **Settings → Devices & services → Add integration → "Rheidon EV Charger".**

4. Enter the **email + password of your official Rheidon+ account** (the same credentials
   you use in the Rheidon+ app), then pick your charger from the list.

5. Done. The integration polls the charger every 30 seconds and creates one device with
   all entities.

**Requirements:** Home Assistant 2024.1 or newer, internet access to
`api.rheidon-tech.com`. No extra Python packages — the component uses HA's bundled
`aiohttp`.

---

## 2. Read this before using the control entities

- The **read/telemetry side is verified** against the live charger (cloud probe
  2026-12-19: login, device list/detail, and MQTT handshake all worked).
- The **control commands are mapped from the app but not yet proven on a live charger** —
  `start`, `stop`, `set current`, `set mode`, `delay`, and `plug-now` have not been sent to
  a real unit yet. Verify them first (section 4) before trusting the control entities.
- The integration stores your account email + password in Home Assistant's config entry
  storage (`config/.storage`) so it can re-login when the token expires. Keep your HA
  install secure.

---

## 3. Entities created (per charger)

| Domain | Entity | Notes |
| --- | --- | --- |
| `binary_sensor` | Online, Charging, Fault | `Charging` = `status == 2`; `Fault` = `errCode`/`faultType` set |
| `sensor` | Charging power (kW), Power L2/L3, Voltage L1/L2/L3 (V), Energy (kWh, `total_increasing`), Charge progress, Status, Max current, Firmware, IP address, Last report time | power/voltage per phase; energy from `electricQuantity` |
| `number` | Charge current (6–16 A), Charge delay (0–720 min) | delay 0 = disabled |
| `select` | Charge mode (`ECO` / `MAX` / `Manual` / `Plug Now`) | |
| `switch` | Plug now | |
| `button` | Start charging, Stop charging | |

---

## 4. Verify control commands first (recommended, from any computer)

The bundled field toolkit uses the exact same REST endpoints as the integration. Run these
once with the vehicle/load in a safe state:

```bash
export RHEIDON_USERNAME='you@example.com'
export RHEIDON_PASSWORD='...'

# Read-only: login, device list/detail, MQTT handshake
python3 rheidon_toolkit.py cloud probe --out evidence/cloud1

# Guarded control tests (require --yes; change charger state)
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-current 6 --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --set-mode Manual --start --out evidence/cloud-control
python3 rheidon_toolkit.py cloud control --device-no <deviceNo> --yes \
  --stop --out evidence/cloud-control
```

`--device-no` is the 8-character device id shown by `cloud probe`. If these succeed, the
Home Assistant control entities will work as-is.

Run the offline test suite to confirm the package is intact:

```bash
python3 -m unittest discover -s tests
```

---

## 5. Security / trust notes

- **Do not** enter real account credentials into the untrusted APKPure build referenced in
  `docs/provenance.md` (it is not included in this package). Use the official Play/vendor
  Rheidon+ app account.
- The toolkit's `cloud` commands strip tokens/passwords/device ids from their evidence
  output, and `--redact-ips` masks private IP host bits.
- The MQTT broker credential embedded in the toolkit (`rheidon/cloud.py`) is a shared,
  app-wide credential extracted from the official bundle; treat it as public and keep it
  out of any evidence you share.

---

## 6. Verified vs unverified

| Area | Status |
| --- | --- |
| Cloud login, device list, device detail | ✅ Verified live (2026-12-19) |
| MQTT WebSocket connect + subscribe | ✅ Verified live (0 messages while idle — event-driven) |
| Telemetry field names/units | ✅ Confirmed from live `detail` payload |
| Control commands (start/stop/current/mode/delay/plug-now) | ⚠️ Mapped, not yet live-verified |
| `delay` vs `delay2` endpoint | ⚠️ Unverified (integration tries `delay2` then `delay`) |
| Token lifetime / re-login | ⚠️ Unknown (integration re-logs in on HTTP 401) |
| OCPP local control | ❌ Ruled out for this unit (no app setting, no inbound connections) |
| BLE A002 local control | ⏸ Deferred (needs a Bluetooth scan path) |

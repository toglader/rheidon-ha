# Rheidon EV Charger for Home Assistant

A Home Assistant custom integration for the Rheidon WB500-11K / WB500-11K-C-EU wallbox.

> **Version 1.0.7**

> ⚠️ **Cloud-based.** This integration controls the charger through the official Rheidon
> cloud (`api.rheidon-tech.com`). It requires an internet connection and a Rheidon+
> account.
>
> For fully local control without the cloud, see the separate
> [Rheidon Local (OCPP) integration](https://github.com/toglader/rheidon-local-ha).

## Installation

### Option 1: HACS (recommended)

1. In Home Assistant, open **HACS** from the sidebar → **Integrations**.
2. Click the **three-dot menu (⋮)** in the top-right → **Custom repositories**.
3. Fill in the dialog:
   - **Repository**: `https://github.com/toglader/rheidon-ha`
   - **Category**: `Integration`
4. Click **Add**, then search for **"Rheidon EV Charger"** and click **Download**.
5. Restart Home Assistant when HACS asks.
6. Go to **Settings → Devices & services → Add integration** → **"Rheidon EV Charger"**.

### Option 2: Manual

1. Copy the `custom_components/rheidon` folder into your Home Assistant config directory:

   ```
   <config>/custom_components/rheidon/
   ```

2. Restart Home Assistant.
3. Go to **Settings → Devices & services → Add integration** and search for
   **"Rheidon EV Charger"**.

### Configure

Enter your Rheidon+ account email and password, then select your charger.

## Requirements

- Home Assistant 2024.1 or newer
- Internet access to `api.rheidon-tech.com`
- A Rheidon+ account

## Entities

| Domain | Entities |
| --- | --- |
| `binary_sensor` | Online, Charging, Fault, PV enabled, AC500 paired, Network switch |
| `sensor` | Charging power (total, L1/L2/L3), Voltage (L1/L2/L3), Energy, Charge progress, Status, Firmware, IP address, PV mode, Phase, Home total current, AC500 power, AC500 energy, Charge start/end time, Time zone, Netmask |
| `number` | Charge current (6–16 A), Charge delay (0–720 min) |
| `select` | Charge mode (ECO / MAX / Manual / Plug Now) |
| `switch` | Plug now |
| `button` | Start charging, Stop charging |

The coordinator polls the charger every 30 seconds.

## License

[MIT](LICENSE)

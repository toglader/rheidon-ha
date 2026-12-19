# Rheidon EV Charger for Home Assistant

A Home Assistant custom integration for the Rheidon WB500-11K / WB500-11K-C-EU wallbox.

> ⚠️ **Cloud-based.** This integration controls the charger through the official Rheidon
> cloud (`api.rheidon-tech.com`). It requires an internet connection and a Rheidon+
> account. There is no local control on this unit.

## Installation

1. Copy the `custom_components/rheidon` folder into your Home Assistant config directory:

   ```
   <config>/custom_components/rheidon/
   ```

2. Restart Home Assistant.

3. Go to **Settings → Devices & services → Add integration** and search for
   **"Rheidon EV Charger"**.

4. Enter your Rheidon+ account email and password, then select your charger.

## Requirements

- Home Assistant 2024.1 or newer
- Internet access to `api.rheidon-tech.com`
- A Rheidon+ account

## Entities

| Domain | Entities |
| --- | --- |
| `binary_sensor` | Online, Charging, Fault |
| `sensor` | Charging power (total, L1/L2/L3), Voltage (L1/L2/L3), Energy, Charge progress, Status, Firmware, IP address |
| `number` | Charge current (6–16 A), Charge delay (0–720 min) |
| `select` | Charge mode (ECO / MAX / Manual / Plug Now) |
| `switch` | Plug now |
| `button` | Start charging, Stop charging |

The coordinator polls the charger every 30 seconds.

## License

[MIT](LICENSE)

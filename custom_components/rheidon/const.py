"""Constants for the Rheidon EV charger integration."""

DOMAIN = "rheidon"

CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_DEVICE_NO = "device_no"
CONF_DEV_ID = "dev_id"
CONF_BIND_ID = "bind_id"
CONF_DEVICE_NAME = "device_name"
CONF_DEVICE_MODEL = "device_model"

DEFAULT_POLL_INTERVAL = 30
DEFAULT_TIMEOUT = 20

API_BASE_URL = "https://api.rheidon-tech.com"

# Charge mode strings observed in the app UI.
CHARGE_MODES = ("ECO", "MAX", "Manual", "Plug Now")

# 11K model: charge current limits (A) and delay range (minutes).
CURRENT_MIN = 6
CURRENT_MAX_DEFAULT = 16
DELAY_MIN = 0
DELAY_MAX = 720

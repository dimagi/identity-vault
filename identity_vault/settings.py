"""Django settings for the vault worker.

The vault has no web UI and no inbound endpoint (D4): no URLs, admin, sessions or auth. Django
provides the ORM, migrations and management commands, which is how every vault process starts.
"""

import logging.config
import os
import secrets
from pathlib import Path

from identity_vault import config, logs

BASE_DIR = Path(__file__).resolve().parent.parent

VAULT = config.load(os.environ)

# Nothing is signed: there are no sessions, cookies, tokens or password resets. Django still
# requires a value, so each process makes its own.
SECRET_KEY = secrets.token_urlsafe(50)
DEBUG = False
ALLOWED_HOSTS: list[str] = []
ROOT_URLCONF = None

INSTALLED_APPS = ["identity_vault.core"]
MIDDLEWARE: list[str] = []

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": VAULT.database.host,
        "PORT": VAULT.database.port,
        "NAME": VAULT.database.name,
        "USER": VAULT.database.user,
        "PASSWORD": VAULT.database.password,
        "CONN_MAX_AGE": 60,
        "OPTIONS": {"connect_timeout": 5},
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

USE_TZ = True
TIME_ZONE = "UTC"
USE_I18N = False

# Logging is configured here, not by Django, so that Django's default handlers (console, mail
# admins) never exist: every logger propagates to the one allow-list handler (08 §7).
LOGGING_CONFIG = None
logging.config.dictConfig(logs.logging_config())

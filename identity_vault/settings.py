"""Django settings for the vault worker.

The vault has no web UI and no inbound endpoint (D4): no URLs, admin, sessions or auth. Django
provides the ORM, migrations and management commands, which is how every vault process starts
(`entrypoint.main`).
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

_DB_OPTIONS: dict = {
    "connect_timeout": 5,
    # Parameters travel separately from the statement text, so a statement PostgreSQL logs never
    # carries values. The server's logging settings are the other half (compose; I1a).
    "server_side_binding": True,
}
if not VAULT.is_local:
    _DB_OPTIONS |= {"sslmode": "verify-full", "sslrootcert": str(VAULT.database.sslrootcert)}

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": VAULT.database.host,
        "PORT": VAULT.database.port,
        "NAME": VAULT.database.name,
        "USER": VAULT.database.user,
        "PASSWORD": VAULT.database.password,
        "OPTIONS": _DB_OPTIONS,
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

USE_TZ = True
TIME_ZONE = "UTC"
USE_I18N = False

# Logging is configured here, not by Django, so that Django's default handlers (console, mail
# admins) never exist: every logger propagates to the one allow-list handler (08 §7). This runs for
# every way the settings load, tests included. The process-wide hooks (stdout, stderr, uncaught
# exceptions) are installed by `entrypoint.main`, since tests must not have them.
LOGGING_CONFIG = None
logging.config.dictConfig(logs.logging_config())

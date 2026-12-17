"""How a vault process starts, run as a real process: `manage.py`, with every hook installed."""

import json
import os
import subprocess
import sys
from pathlib import Path

from tests.support import KMS_ROLE_SETTINGS

REPO = Path(__file__).resolve().parent.parent
PASSWORD = "vault-local-only"
STAGING = {
    "VAULT_ENVIRONMENT": "staging",
    "VAULT_DB_HOST": "db.invalid",
    "VAULT_DB_PORT": "5432",
    "VAULT_DB_NAME": "vault",
    "VAULT_DB_USER": "worker",
    "VAULT_DB_PASSWORD": "not-used",
    "VAULT_DB_SSLROOTCERT": "/nonexistent/ca.pem",
    "VAULT_INBOX_QUEUE": "inbox",
    "VAULT_INBOX_DLQ_QUEUE": "inbox-dlq",
    "VAULT_OUTBOX_QUEUE": "outbox",
    "VAULT_LOG_BUCKET": "log",
    **KMS_ROLE_SETTINGS,
}


def run(*args: str, **env: str) -> tuple[int, list[dict]]:
    """Runs manage.py and returns its exit code and every line it wrote, which must all be JSON."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "AWS_ENDPOINT_URL"))}
    base.pop("DJANGO_SETTINGS_MODULE", None)
    result = subprocess.run(
        [sys.executable, "manage.py", *args],
        cwd=REPO,
        env={**base, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.stderr == ""  # stderr is routed to the log as counts
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    return result.returncode, lines


def test_a_missing_environment_is_refused_by_name():
    code, lines = run("check")
    assert code == 2
    assert [(r["event"], r.get("setting"), r.get("problem")) for r in lines] == [
        ("config_refused", "VAULT_ENVIRONMENT", "required")
    ]


def test_an_unknown_command_is_logged_by_name():
    code, lines = run("vault_selfchek", VAULT_ENVIRONMENT="local")
    assert code == 2
    assert [(r["event"], r.get("command")) for r in lines] == [("command_unknown", "vault_selfchek")]


def test_a_failing_command_is_logged_as_its_class_and_frames(tmp_path):
    code, lines = run("vault_selfcheck", "--setup-local", **STAGING)
    assert code == 1
    events = [r["event"] for r in lines]
    assert events == ["selfcheck.refused", "uncaught_exception"]
    assert lines[1]["exc_class"] == "django.core.management.base.CommandError"
    assert any("vault_selfcheck.py:handle:" in frame for frame in lines[1]["exc_frames"])


def test_command_output_on_stdout_becomes_counts():
    # diffsettings prints every setting, the database password included.
    code, lines = run("diffsettings", VAULT_ENVIRONMENT="local")
    assert code == 0
    assert lines and {r["event"] for r in lines} == {"stdout_write"}
    assert PASSWORD not in json.dumps(lines)

import io
import json
import logging

import botocore.httpsession
import pytest
from django.db import connections
from django.db.models.signals import post_migrate

from identity_vault import logs

OUTPUT_KEYS = {"ts", "level", "logger", "event", "dropped", "exc_class", "exc_frames", "exc_chain"} | set(logs.FIELDS)

# Event names the log tests use, as the action worker (V1c) will register them.
logs.register_events("action.processed", "action.failed", "action.rejected")


def _is_vault_logger(name: str) -> bool:
    return name == logs.OWN_LOGGERS or name.startswith(logs.OWN_LOGGERS + ".")


class _StrictHandler(logging.Handler):
    """Collects what the allow-list dropped from records logged by vault code, at every level."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.setFormatter(logs.AllowListFormatter())
        self.violations: list[tuple[str, list[str]]] = []

    def emit(self, record: logging.LogRecord) -> None:
        if _is_vault_logger(record.name):
            dropped = json.loads(self.format(record)).get("dropped")
            if dropped:
                self.violations.append((record.name, dropped))


@pytest.fixture(autouse=True)
def strict_vault_logs(request):
    """Fails any test in which vault code logs a field, value or message the allow-list drops.

    Vault loggers are opened to DEBUG for the test, so a debug call can't hide a violation.
    """
    handler = _StrictHandler()
    vault_logger = logging.getLogger(logs.OWN_LOGGERS)
    previous_level = vault_logger.level
    vault_logger.setLevel(logging.DEBUG)
    logging.getLogger().addHandler(handler)
    try:
        yield handler.violations
    finally:
        logging.getLogger().removeHandler(handler)
        vault_logger.setLevel(previous_level)
    if request.node.get_closest_marker("allow_log_violations") is None:
        assert not handler.violations, f"vault code logged unlisted content: {handler.violations}"


class CapturedLogs:
    def __init__(self, stream: io.StringIO):
        self._stream = stream

    @property
    def text(self) -> str:
        return self._stream.getvalue()

    @property
    def records(self) -> list[dict]:
        return [json.loads(line) for line in self.text.splitlines() if line]

    def assert_clean(self, *secrets: str) -> None:
        """Every line is JSON with only allow-listed keys, and none of `secrets` appears anywhere."""
        for record in self.records:
            assert set(record) <= OUTPUT_KEYS, set(record) - OUTPUT_KEYS
        for secret in secrets:
            assert secret not in self.text


class RealAwsRequest(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_real_aws(monkeypatch):
    """No test reaches AWS. Credentials are moto's placeholders, never a developer's own, and a request
    that moto doesn't answer is refused before it leaves the machine: moto answers through botocore's
    `before-send` event, so only a request it doesn't intercept reaches the HTTP session."""
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_ENDPOINT_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/dev/null")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    def refuse(self, request):
        raise RealAwsRequest("a test tried to reach AWS")

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", refuse)


@pytest.fixture
def captured_logs():
    """The allow-list formatter's output for everything logged during the test."""
    stream = io.StringIO()
    handler = logs.JsonLineHandler(stream)
    handler.setFormatter(logs.AllowListFormatter())
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield CapturedLogs(stream)
    finally:
        root.removeHandler(handler)


_LOG_TRUNCATE_TRIGGER = "ALTER TABLE core_logevent {} TRIGGER core_logevent_no_truncate"
_RESTORE_TRIGGER_UID = "tests.restore_log_truncate_trigger"


def _restore_log_truncate_trigger(using="default", **kwargs):
    post_migrate.disconnect(dispatch_uid=_RESTORE_TRIGGER_UID)
    with connections[using].cursor() as cursor:
        cursor.execute(_LOG_TRUNCATE_TRIGGER.format("ENABLE"))


@pytest.fixture
def committing_db(transactional_db):
    """A database whose writes really commit, for tests that use several connections (races).

    After such a test pytest-django empties every table with TRUNCATE, which the vault log's trigger
    refuses (migration 0002). As the table's owner, this switches that one trigger off just before
    the flush, and back on from the flush's own `post_migrate` signal, so no other test runs without it.
    """
    yield
    with connections["default"].cursor() as cursor:
        cursor.execute(_LOG_TRUNCATE_TRIGGER.format("DISABLE"))
    post_migrate.connect(_restore_log_truncate_trigger, dispatch_uid=_RESTORE_TRIGGER_UID, weak=False)


@pytest.fixture
def installed_hooks():
    """`logs.install()` for the duration of a test: warnings and uncaught exceptions.

    Not stdout or stderr: pytest restores its own at the start of each test call, so a test of
    either installs the hooks itself.
    """
    undo = logs.install()
    try:
        yield
    finally:
        undo()

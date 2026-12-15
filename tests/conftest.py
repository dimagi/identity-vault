import io
import json
import logging
import os

import pytest

from identity_vault import logs

# moto runs in-process for the tests, so boto3 must not be pointed at a server, and needs
# placeholder credentials and a region. Set before Django or boto3 read them.
os.environ.pop("AWS_ENDPOINT_URL", None)
os.environ.update(
    {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "eu-west-1"}
)

OUTPUT_KEYS = {"ts", "level", "logger", "event", "dropped", "exc_class", "exc_frames", "exc_chain"} | set(logs.FIELDS)


@pytest.fixture(autouse=True)
def strict_vault_logs(request):
    """Fails any test in which vault code logs a field, value or message the allow-list drops."""
    violations: list[tuple[str, list[str]]] = []

    def record(name: str, dropped: list[str]) -> None:
        violations.append((name, dropped))

    logs.VIOLATION_HOOKS.append(record)
    yield violations
    logs.VIOLATION_HOOKS.remove(record)
    if request.node.get_closest_marker("allow_log_violations") is None:
        assert not violations, f"vault code logged unlisted content: {violations}"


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


@pytest.fixture
def installed_hooks():
    """`logs.install()` for the duration of a test: warnings and uncaught exceptions.

    Not stderr: pytest restores its own sys.stderr at the start of each test call, so a test of
    stderr installs the hooks itself.
    """
    undo = logs.install()
    try:
        yield
    finally:
        undo()

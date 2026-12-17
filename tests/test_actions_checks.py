"""The vault's own re-check of each action, and how key-service failures end (04 V1c; 05 §7.2).

Each case runs a scenario vector's inbox message through the worker and compares the queued result
with the vector's expectation, using identity-protocols' matcher."""

from datetime import UTC, datetime, timedelta

import pytest
from identity_protocols_vectors import matching

from identity_vault.core.models import InboxAction, KeyRecord, LogEvent
from identity_vault.keys import KeyServiceError, UnknownKey
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.worker import actions, attempts, intake
from identity_vault.worker.context import Context
from tests.builders import MESSAGE_ID, at, body, resealed, run_step, scenario, seed_vault

pytestmark = pytest.mark.django_db


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


@pytest.mark.parametrize(
    "vector_id",
    [
        "vault-application-mismatch",
        "vault-decrypt-failed",
        "vault-recheck-envelope-malformed",
        "vault-recheck-id-not-owned",
        "vault-inbox-action-id-mismatch",
        "vault-inbox-envelope-sha256-mismatch",
        "vault-enrol-strategy-not-accepted",
    ],
)
def test_each_rejection_is_answered_as_the_vector_expects(vector_id, provider):
    vector = scenario(vector_id)
    seed_vault(vector, provider)
    emitted = run_step(vector, 0, provider)
    (expected,) = vector["expect"]["vault"]["steps"]
    assert matching.check_step(expected["outbox"], emitted) == []


def test_a_rejected_action_keeps_no_envelope_and_has_a_vault_log_entry(provider):
    vector = scenario("vault-recheck-id-not-owned")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    row = InboxAction.objects.get()
    assert (row.state, row.envelope, row.code) == ("final", None, "ID_NOT_OWNED")
    event = LogEvent.objects.get(kind="action")
    assert (event.envelope_sha256, event.code, event.actor_ref) == (
        row.envelope_sha256,
        "ID_NOT_OWNED",
        row.submitter_uaid,
    )


def test_an_envelope_received_after_its_key_was_retired_is_key_retired(provider):
    vector = scenario("vault-key-retired")
    seed_vault(vector, provider)
    KeyRecord.objects.filter(kid__endswith=":t1").update(retired_at=at("2027-01-15T09:10:00.000Z"))
    (late,) = run_step(vector, 2, provider)
    assert (late["result"]["status"], late["result"]["code"]) == ("rejected", "KEY_RETIRED")


class FailingUnwrap(LocalKeyProvider):
    def __init__(self, directory, error):
        super().__init__(directory)
        self.error = error

    def decrypt_content_key(self, kid, encrypted_key):
        raise self.error


@pytest.fixture
def seeded(tmp_path):
    vector = scenario("vault-dedup-by-action-id")
    seed_vault(vector, LocalKeyProvider(tmp_path / "keys"))
    return vector


def test_a_retryable_key_service_error_retries_the_action(seeded, tmp_path, captured_logs):
    failing = FailingUnwrap(tmp_path / "keys", KeyServiceError("ThrottlingException"))
    assert run_step(seeded, 0, failing) == []
    row = InboxAction.objects.get()
    assert (row.state, row.attempts, row.last_error_code) == ("received", 1, "ThrottlingException")
    assert row.next_attempt_at == at(seeded["steps"][0]["at"]) + attempts.FIRST_BACKOFF
    assert row.envelope is not None
    assert [r["event"] for r in captured_logs.records if r["event"].startswith("action.")] == ["action.retry"]


def test_retries_end_in_error_after_the_horizon(seeded, tmp_path):
    failing = FailingUnwrap(tmp_path / "keys", KeyServiceError("ThrottlingException"))
    start = at(seeded["steps"][0]["at"])
    run_step(seeded, 0, failing)
    later = start + attempts.HORIZON + timedelta(minutes=1)
    InboxAction.objects.update(next_attempt_at=later)
    ctx = Context(provider=failing, clock=lambda: later)
    assert actions.process_next(ctx)
    row = InboxAction.objects.get()
    assert (row.state, row.status, row.code, row.envelope) == ("final", "error", None, None)


@pytest.mark.parametrize(
    "error", [KeyServiceError("AccessDeniedException"), KeyServiceError("DisabledException"), UnknownKey()]
)
def test_a_key_error_no_retry_can_fix_fails_the_action_as_error(seeded, tmp_path, error, captured_logs):
    (message,) = run_step(seeded, 0, FailingUnwrap(tmp_path / "keys", error))
    assert (message["result"]["status"], message["result"]["code"]) == ("error", None)
    (failed,) = [r for r in captured_logs.records if r["event"] == "action.failed"]
    assert failed["error_code"] in ("AccessDeniedException", "DisabledException", "UnknownKey")


def test_an_unexpected_exception_is_retried_not_answered(seeded, tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "_open", lambda *args: 1 / 0)
    assert run_step(seeded, 0, LocalKeyProvider(tmp_path / "keys")) == []
    row = InboxAction.objects.get()
    assert (row.state, row.last_error_code) == ("received", attempts.UNEXPECTED)
    assert row.envelope is not None


def test_a_malformed_vault_key_in_the_header_is_answered_not_stuck(provider):
    """The header's vault key is a plain string until the ID loop checks it, so the row takes it only
    then: a value its column refuses can't stop the action being answered."""
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    for bad in ("bad key with spaces", "uk-1-" + "x" * 70):
        message = resealed("results-left-entry-left-samples", 0, vault_key=bad)
        intake.ingest(body(message), message_id=MESSAGE_ID)
        ctx = Context(provider=provider, clock=lambda: at(vector["steps"][0]["at"]))
        while actions.process_next(ctx):
            pass
        row = InboxAction.objects.get(action_id=message["action_id"])
        assert (row.state, row.status, row.code, row.vault_key) == ("final", "rejected", "ID_MALFORMED", None)
        assert row.envelope is None
        event = LogEvent.objects.get(kind="action", envelope_sha256=row.envelope_sha256)
        assert (event.action_id, event.vault_key) == (None, None)


def test_the_backoff_doubles_to_its_limit():
    assert [attempts.backoff(n).total_seconds() for n in (1, 2, 3, 6, 50)] == [30, 60, 120, 900, 900]


def test_a_row_another_worker_holds_is_skipped(seeded, tmp_path):
    """Two workers never process one action at once: the claim skips locked rows."""
    intake.ingest(body(seeded["steps"][0]["deliver"]), message_id=MESSAGE_ID)
    now = datetime(2027, 1, 15, 9, 1, tzinfo=UTC)
    first = attempts.claim(InboxAction, now, ("received_at",))
    assert first is not None
    assert attempts.claim(InboxAction, now, ("received_at",)) is None  # leased, not yet due again

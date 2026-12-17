"""Enrolling, verifying, parking and pre-tombstoning (04 V1c; 05 §7.3; D33), checked against the
scenario vectors' expectations with identity-protocols' matcher."""

import json
import math
import threading
import time
from datetime import timedelta

import pytest
from django.db import connection
from identity_protocols_vectors import matching

from identity_vault.config import Limits
from identity_vault.core.models import Entry, InboxAction, KeyRecord, LogEvent, RegisteredModel
from identity_vault.keys import KeyServiceError
from identity_vault.keys.entries import open_templates
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.matching import MatcherRefused, Score
from identity_vault.matching.stub import StubPalmMatcher
from identity_vault.worker import actions, attempts, intake, results
from identity_vault.worker.context import Context
from tests.builders import MESSAGE_ID, at, body, plaintext_of, resealed, run_step, scenario, seed_vault

pytestmark = pytest.mark.django_db

ENTRY_STATES = {"active": "active", "withdrawn": "tombstoned", "pre_tombstone": "pre_tombstoned"}


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


def run_vector(vector_id: str, provider, **options) -> dict:
    """Run every vault step of a vector; return each step's queued messages by index."""
    vector = scenario(vector_id)
    seed_vault(vector, provider)
    return vector, {
        i: run_step(vector, i, provider, **options)
        for i, step in enumerate(vector["steps"])
        if "deliver" in step or "tick" in step
    }


def assert_as_expected(vector: dict, emitted: dict) -> None:
    expected = vector["expect"]["vault"]
    for step in expected["steps"]:
        problems = matching.check_step(step["outbox"], emitted[step["step"]], ordered=step.get("ordered", False))
        assert problems == [], (step["step"], problems)
    entries = {e.vault_key: ENTRY_STATES[e.status] for e in Entry.objects.all()}
    assert entries == expected["entries"]
    pending = [row.action_id for row in InboxAction.objects.exclude(state="final")]
    assert matching.same_items(expected["pending"], pending)


@pytest.mark.parametrize(
    "vector_id",
    [
        "results-left-entry-left-samples",
        "ooo-verifies-scored-in-received-order",
        "ooo-delete-before-enrol-same-case",
        "ooo-delete-before-enrol-other-case",
        "ooo-verify-expires",
        "loop-slug-only-match",
        "vault-vault-key-exists",
        "vault-dedup-by-action-id",
    ],
)
def test_the_vector_runs_as_expected(vector_id, provider):
    vector, emitted = run_vector(vector_id, provider)
    assert_as_expected(vector, emitted)


def stored_record(entry: Entry, provider) -> dict:
    return json.loads(open_templates(provider, actions._sealed(entry), entry.vault.vault_id, entry.vault_key))


def test_an_enrolment_is_stored_sealed_and_its_envelope_dropped(provider):
    vector, _ = run_vector("results-left-entry-left-samples", provider)
    entry = Entry.objects.get()
    assert entry.status == "active" and entry.at_rest_key_id.endswith(":r1")
    assert entry.consent_ref and entry.case_id and entry.enrolled_by_uaid
    record = json.loads(plaintext_of(vector["steps"][0]["deliver"]))
    vector_text = record["templates"][0]["vector"]
    assert vector_text.encode() not in bytes(entry.ciphertext)  # stored encrypted, not as sent
    assert [t["vector"] for t in stored_record(entry, provider)["templates"]] == [
        t["vector"] for t in record["templates"]
    ]
    assert not InboxAction.objects.filter(state="final", envelope__isnull=False).exists()


def test_an_enrolment_keeps_only_the_records_known_fields(provider):
    """Whatever else the identity app put in the record (05 §3.1 leaves it open) isn't kept."""
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    record = json.loads(plaintext_of(vector["steps"][0]["deliver"]))
    record["raw_image"] = "SECRET-RAW-IMAGE"
    record["templates"][0]["operator"] = "SECRET-NAME"
    message = resealed("results-left-entry-left-samples", 0, plaintext=json.dumps(record).encode())
    vector["steps"][0]["deliver"] = message
    (answer,) = run_step(vector, 0, provider)
    assert answer["result"]["status"] == "ok"
    stored = stored_record(Entry.objects.get(), provider)
    assert set(stored) == {"ver", "modality", "hand", "strategy", "model", "templates"}
    assert "SECRET" not in json.dumps(stored)


def test_a_verify_before_its_enrolment_parks_and_keeps_its_envelope(provider):
    vector = scenario("ooo-verifies-scored-in-received-order")
    seed_vault(vector, provider)
    assert run_step(vector, 0, provider) == []
    row = InboxAction.objects.get()
    assert (row.state, row.waiting_for) == ("parked", "enrolment")
    assert row.envelope == vector["steps"][0]["deliver"]["envelope"]


def test_an_entry_matching_only_by_slug_is_never_scored(provider, monkeypatch):
    calls = []
    monkeypatch.setattr(StubPalmMatcher, "score", lambda self, *args: calls.append(args))
    vector = scenario("loop-slug-only-match")
    seed_vault(vector, provider)
    for i, step in enumerate(vector["steps"]):
        if "deliver" in step:
            run_step(vector, i, provider)
    assert calls == []
    assert InboxAction.objects.get(state="parked").waiting_for == "enrolment"


def without_models(vector_id: str, provider) -> dict:
    """A vault as the vector seeds it, but with no model registered yet: V1c in use, until V2."""
    vector = scenario(vector_id)
    seed_vault(vector, provider)
    RegisteredModel.objects.all().delete()
    return vector


def test_a_verify_for_an_unregistered_model_parks_then_expires(provider):
    vector = without_models("results-left-entry-left-samples", provider)
    (enrolled,) = run_step(vector, 0, provider)
    assert enrolled["result"]["status"] == "ok"  # an enrolment is stored before its model (05 §7.3)
    assert run_step(vector, 1, provider) == []
    verify = InboxAction.objects.get(action_type="verify")
    assert (verify.state, verify.waiting_for) == ("parked", "model")
    later = at(vector["steps"][1]["deliver"]["received_at"]) + timedelta(days=30, minutes=1)
    actions.expire_parked(Context(provider=provider, clock=lambda: later))
    verify.refresh_from_db()
    assert (verify.state, verify.code, verify.envelope) == ("final", "MODEL_NOT_REGISTERED", None)


def test_a_verify_of_a_pre_tombstoned_key_is_withdrawn_even_without_its_model(provider):
    """The entry is looked at, under its key's lock, before the model wait (05 §7.3)."""
    vector = without_models("ooo-delete-before-enrol-same-case", provider)
    run_step(vector, 0, provider)
    run_step(vector, 1, provider)
    (answer,) = run_step(vector, 2, provider)
    assert (answer["result"]["type"], answer["result"]["code"]) == ("verify", "ENTRY_WITHDRAWN")


def test_a_verify_whose_record_is_malformed_is_refused_not_parked(provider):
    vector = without_models("results-left-entry-left-samples", provider)
    vector["steps"][1]["deliver"] = resealed("results-left-entry-left-samples", 1, plaintext=b'{"not": "a record"}')
    (answer,) = run_step(vector, 1, provider)
    assert answer["result"]["code"] == "RECORD_INVALID"
    assert not InboxAction.objects.filter(state="parked").exists()


class FlakyUnwrap(LocalKeyProvider):
    """Throttled on the unwraps numbered in `failing` (from 1)."""

    def __init__(self, directory, failing):
        super().__init__(directory)
        self.calls, self.failing = 0, failing

    def decrypt_content_key(self, kid, encrypted_key):
        self.calls += 1
        if self.calls in self.failing:
            raise KeyServiceError("ThrottlingException")
        return super().decrypt_content_key(kid, encrypted_key)


def deliver(message: dict, provider, when) -> None:
    intake.ingest(body(message), message_id=MESSAGE_ID)
    ctx = Context(provider=provider, clock=lambda: when)
    while actions.process_next(ctx):
        pass


def test_a_verify_resumed_days_after_it_parked_still_gets_its_retries(tmp_path):
    """Its retry horizon counts from the resume, not from when it parked."""
    vector = scenario("results-left-entry-left-samples")
    provider = FlakyUnwrap(tmp_path / "keys", failing={3})  # the verify, the enrolment, then the resume
    seed_vault(vector, provider)
    enrol, verify = vector["steps"][0]["deliver"], vector["steps"][1]["deliver"]
    parked_at = at(verify["received_at"])
    deliver(verify, provider, parked_at)
    resumed_at = parked_at + timedelta(days=2)
    deliver(enrol, provider, resumed_at)
    row = InboxAction.objects.get(action_type="verify")
    assert (row.state, row.last_error_code, row.first_attempt_at) == ("received", "ThrottlingException", resumed_at)
    InboxAction.objects.filter(pk=row.pk).update(next_attempt_at=resumed_at)
    ctx = Context(provider=provider, clock=lambda: resumed_at + timedelta(minutes=1))
    assert actions.process_next(ctx)
    row.refresh_from_db()
    assert (row.state, row.status) == ("final", "ok")


def test_a_verify_parked_past_its_30_days_is_never_scored_by_a_late_enrolment(provider):
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    enrol, verify = vector["steps"][0]["deliver"], vector["steps"][1]["deliver"]
    deliver(verify, provider, at(verify["received_at"]))
    deliver(enrol, provider, at(verify["received_at"]) + timedelta(days=30, minutes=1))
    row = InboxAction.objects.get(action_type="verify")
    assert (row.state, row.code) == ("final", "ENROLMENT_NOT_RECEIVED")


def test_a_result_that_cant_be_sent_is_retried_then_answered_error(provider, monkeypatch):
    """A failure while answering is retried like any other, not left to crash the worker (V1c's review)."""
    monkeypatch.setattr(StubPalmMatcher, "score", lambda self, e, v, threshold: Score("match", math.nan, threshold))
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    assert run_step(vector, 1, provider) == []
    row = InboxAction.objects.get(action_id=vector["steps"][1]["deliver"]["action_id"])
    assert (row.state, row.last_error_code) == ("received", "unexpected")
    later = row.first_attempt_at + attempts.HORIZON + timedelta(minutes=1)
    InboxAction.objects.filter(pk=row.pk).update(next_attempt_at=later)
    assert actions.process_next(Context(provider=provider, clock=lambda: later))
    row.refresh_from_db()
    assert (row.state, row.status, row.code, row.envelope) == ("final", "error", None, None)


def test_a_matcher_can_refuse_a_verify_with_a_code(provider, monkeypatch):
    def refuse(self, enrolment, verify, threshold):
        raise MatcherRefused("HAND_MISMATCH")

    monkeypatch.setattr(StubPalmMatcher, "score", refuse)
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    (answer,) = run_step(vector, 1, provider)
    assert (answer["result"]["status"], answer["result"]["code"]) == ("rejected", "HAND_MISMATCH")


def test_an_envelope_received_before_its_key_was_retired_is_still_opened(provider):
    vector = scenario("vault-key-retired")
    seed_vault(vector, provider)
    KeyRecord.objects.filter(kid__endswith=":t1").update(retired_at=at("2027-01-15T09:10:00.000Z"))
    (result,) = run_step(vector, 1, provider)
    assert (result["result"]["status"], result["result"]["code"]) == ("ok", None)


def test_verifies_over_the_limit_are_rate_limited_and_flagged(provider):
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    limits = Limits(new_vaults_per_day=50, verify_limit=1, verify_window_hours=24)
    run_step(vector, 0, provider, limits=limits)
    (first,) = run_step(vector, 1, provider, limits=limits)
    assert first["result"]["status"] == "ok"
    # A second verify of the same key, as the worker meets it: the same sealed samples under another
    # action ID. (Matching an action ID to its envelope is the intake's check, not this one's.)
    verify = vector["steps"][1]["deliver"]
    second = InboxAction.objects.create(
        action_id=verify["action_id"][:-12] + "0" * 12,
        submitter_uaid=verify["submitter_uaid"],
        received_at=at(verify["received_at"]),
        envelope_sha256=verify["envelope_sha256"],
        envelope=verify["envelope"],
    )
    later = at(vector["steps"][1]["at"]) + timedelta(minutes=1)
    actions.process(second.pk, Context(provider=provider, clock=lambda: later, limits=limits))
    second.refresh_from_db()
    assert (second.status, second.code) == ("rejected", "RATE_LIMITED")
    assert second.code in results.FLAGGED_CODES  # so V3 reports it


def test_a_window_later_the_key_can_be_verified_again(provider):
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    limits = Limits(new_vaults_per_day=50, verify_limit=1, verify_window_hours=1)
    run_step(vector, 0, provider, limits=limits)
    run_step(vector, 1, provider, limits=limits)
    verify = vector["steps"][1]["deliver"]
    second = InboxAction.objects.create(
        action_id=verify["action_id"][:-12] + "0" * 12,
        submitter_uaid=verify["submitter_uaid"],
        received_at=at(verify["received_at"]),
        envelope_sha256=verify["envelope_sha256"],
        envelope=verify["envelope"],
    )
    later = at(vector["steps"][1]["at"]) + timedelta(hours=1, minutes=1)
    actions.process(second.pk, Context(provider=provider, clock=lambda: later, limits=limits))
    second.refresh_from_db()
    assert second.status == "ok"


def test_a_delete_of_an_existing_entry_is_error_until_v1d(provider):
    """D51: deleting an entry is V1d's; until then the vault answers `error`, and the entry stays."""
    vector = scenario("vault-delete-case-mismatch")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    (answer,) = run_step(vector, 1, provider)
    assert (answer["result"]["type"], answer["result"]["status"], answer["result"]["code"]) == (
        "delete",
        "error",
        None,
    )
    assert Entry.objects.get().status == "active"


def test_every_action_of_every_type_has_a_vault_log_entry(provider):
    """Rejected, parked-then-expired, pre-tombstoning and scored actions alike."""
    seed_vault(scenario("results-left-entry-left-samples"), provider)
    for vector_id in ("ooo-delete-before-enrol-other-case", "results-left-entry-left-samples", "ooo-verify-expires"):
        vector = scenario(vector_id)
        for i, step in enumerate(vector["steps"]):
            if "deliver" in step or "tick" in step:
                run_step(vector, i, provider)
    final = InboxAction.objects.filter(state="final")
    assert {row.action_type for row in final} == {"enroll", "verify", "delete"}
    logged = set(LogEvent.objects.filter(kind="action").values_list("envelope_sha256", flat=True))
    assert {row.envelope_sha256 for row in final} <= logged
    assert LogEvent.objects.filter(kind="action").count() == final.count()


def test_a_tick_before_30_days_leaves_a_parked_verify_parked(provider):
    vector = scenario("ooo-verify-expires")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    assert run_step(vector, 1, provider) == []
    assert InboxAction.objects.get().state == "parked"


@pytest.mark.parametrize("first", ["verify", "enroll"])
def test_an_enrolment_and_its_parked_verify_racing_on_two_workers_both_resolve(
    committing_db, tmp_path, monkeypatch, first
):
    """The first worker holds the vault key's lock at the point where, without it, the other would miss
    its work: the verify about to park, or the enrolment about to commit having found nothing parked.
    The test goes on only once PostgreSQL shows the second worker waiting for that lock, so it fails
    if the lock is gone (04 V1c)."""
    provider = LocalKeyProvider(tmp_path / "keys")
    vector = scenario("results-left-entry-left-samples")
    seed_vault(vector, provider)
    enrol, verify = (vector["steps"][i]["deliver"] for i in (0, 1))
    for message in (enrol, verify):
        intake.ingest(body(message), message_id=MESSAGE_ID)
    when = at(vector["steps"][1]["at"])
    paused, release, errors = threading.Event(), threading.Event(), []
    held_at = "_park" if first == "verify" else "_score_parked"
    real = getattr(actions, held_at)

    def hold(*args):
        real(*args)
        paused.set()
        release.wait(timeout=10)

    monkeypatch.setattr(actions, held_at, hold)

    def work(action_id):
        try:
            actions.process(
                InboxAction.objects.get(action_id=action_id).pk, Context(provider=provider, clock=lambda: when)
            )
        except Exception as error:  # noqa: BLE001 - reported by the assertion below
            errors.append(error)
        finally:
            connection.close()

    first_id, second_id = (
        (verify["action_id"], enrol["action_id"]) if first == "verify" else (enrol["action_id"], verify["action_id"])
    )
    threads = [threading.Thread(target=work, args=(first_id,)), threading.Thread(target=work, args=(second_id,))]
    threads[0].start()
    assert paused.wait(timeout=10)
    threads[1].start()
    try:
        assert waiting_for_an_advisory_lock(), "the second worker never waited for the vault key's lock"
    finally:
        release.set()
        for thread in threads:
            thread.join(timeout=20)
    assert errors == []
    rows = {row.action_type: row for row in InboxAction.objects.all()}
    assert rows["enroll"].status == "ok"
    assert (rows["verify"].state, rows["verify"].status) == ("final", "ok")


def waiting_for_an_advisory_lock(timeout: float = 5) -> bool:
    """Whether some session is waiting for an advisory lock, within `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            if cursor.fetchone()[0]:
                return True
        time.sleep(0.05)
    return False

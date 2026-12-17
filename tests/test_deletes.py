"""Deletes (04 V1d; 05 §5, §7.3; D33, D36, D47, D53): an entry withdrawn at once and purged 72 hours
later; the delete rate limit, per submitter; an operator's release and undo; and an entry that stays
withdrawn while any of its deletes stands."""

import json
import threading
import uuid
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from identity_protocols import resources
from identity_protocols_vectors import matching
from moto import mock_aws

from identity_vault.config import Limits
from identity_vault.core.models import (
    DecisionKind,
    DecisionRun,
    DeleteReason,
    Deletion,
    Entry,
    InboxAction,
    LogEvent,
    OperatorDecision,
    RegisteredModel,
)
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.matching.stub import StubPalmMatcher
from identity_vault.vault_log import object_key
from identity_vault.worker import actions, decisions, deletes, intake, shipping
from identity_vault.worker.context import Context
from tests.builders import (
    MESSAGE_ID,
    at,
    body,
    command,
    create_log_bucket,
    delivered,
    resealed,
    run_step,
    scenario,
    seed_vault,
    waiting_for_an_advisory_lock,
)

pytestmark = pytest.mark.django_db

VECTOR = "vault-verify-after-delete"
ENROLLER, DELETER, OTHER = "k3f9q2abcd", "m7wx4trs2e", "p4bn8cvx2d"
ENROL, DELETE, VERIFY = 0, 1, 2


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


@pytest.fixture
def vector(provider):
    """The vector's vault, with its entry enrolled by ENROLLER."""
    vector = scenario(VECTOR)
    seed_vault(vector, provider)
    run_step(vector, ENROL, provider)
    return vector


def results(messages: list[dict]) -> list[tuple]:
    return [(m["result"]["type"], m["result"]["status"], m["result"]["code"]) for m in messages]


def limits(per_hour: int = 10, non_enroller_per_day: int = 10) -> Limits:
    return Limits(
        new_vaults_per_day=50,
        verify_limit=20,
        verify_window_hours=24,
        deletes_per_submitter_hour=per_hour,
        non_enroller_deletes_per_submitter_day=non_enroller_per_day,
    )


def send(vector: dict, provider, message: dict | None, when: str, **options) -> list[dict]:
    """A pass at `when`, delivering `message` if there is one."""
    vector["steps"].append({"at": when, **({"deliver": message} if message else {})})
    return run_step(vector, len(vector["steps"]) - 1, provider, **options)


def tick(vector: dict, provider, when: str, **options) -> list[dict]:
    return send(vector, provider, None, when, **options)


def first_key() -> str:
    return Entry.objects.order_by("pk").first().vault_key


def enrol_another(vector: dict, provider) -> str:
    """Enrol one more entry for ENROLLER, on the same case; returns its vault key."""
    vault_key = f"uk-1-{ENROLLER}-{uuid.uuid4()}"
    message = resealed(VECTOR, ENROL, action_id=f"uk-1-{ENROLLER}-{uuid.uuid4()}", vault_key=vault_key)
    send(vector, provider, message, vector["steps"][ENROL]["at"])
    return vault_key


def delete_of(vault_key: str, submitter: str = DELETER, **header) -> dict:
    """The vector's delete of `vault_key`, by `submitter`, with a new action ID."""
    action_id = f"uk-1-{submitter}-{uuid.uuid4()}"
    return {
        **resealed(VECTOR, DELETE, action_id=action_id, vault_key=vault_key, **header),
        "submitter_uaid": submitter,
    }


def another_case() -> dict:
    from identity_protocols import envelope

    header = envelope.parse_header(delivered(VECTOR, DELETE)["envelope"]).header
    return {"context": {**header["context"], "case_id": "another-case"}}


def operator(command_name: str, delete_id: str, reason: str) -> OperatorDecision:
    with mock_aws():
        call_command(command_name, delete_id, reason=reason)
    return OperatorDecision.objects.order_by("pk").last()


def release(delete_id: str) -> OperatorDecision:
    return operator("vault_release_held", delete_id, "reviewed")


def undo(delete_id: str) -> OperatorDecision:
    return operator("vault_undo_delete", delete_id, "mistaken_delete")


def outcome(decision: OperatorDecision) -> str:
    return DecisionRun.objects.get(decision=decision).outcome


# Device deletes


@pytest.mark.parametrize("vector_id", ["vault-verify-after-delete", "vault-delete-case-mismatch"])
def test_the_vector_runs_as_expected(vector_id, provider):
    vector = scenario(vector_id)
    seed_vault(vector, provider)
    for step in vector["expect"]["vault"]["steps"]:
        emitted = run_step(vector, step["step"], provider)
        assert matching.check_step(step["outbox"], emitted, ordered=step.get("ordered", False)) == [], step["step"]


def test_a_delete_withdraws_the_entry_and_keeps_its_key_material_for_72_hours(vector, provider):
    (answer,) = run_step(vector, DELETE, provider)
    assert results([answer]) == [("delete", "ok", None)]
    assert answer["result"]["delete"] == {"tombstoned": True}
    entry = Entry.objects.get()
    deleted_at = at(vector["steps"][DELETE]["at"])
    assert (entry.status, entry.withdrawn_at) == ("withdrawn", deleted_at)
    assert entry.purge_after == deleted_at + timedelta(hours=72)
    assert entry.ciphertext is not None and entry.wrapped_data_key is not None
    assert entry.purged_at is None


def test_a_delete_is_recorded_with_its_submitter_and_whether_they_enrolled(vector, provider):
    run_step(vector, DELETE, provider)
    deletion = Deletion.objects.get()
    message = delivered(VECTOR, DELETE)
    assert (deletion.source, deletion.action_id, deletion.submitter_uaid) == ("device", message["action_id"], DELETER)
    assert (deletion.by_enroller, deletion.pre_tombstoned, deletion.reason) == (False, False, "consent_withdrawn")
    assert not deletion.is_held and deletion.undone_at is None
    event = LogEvent.objects.get(kind=LogEvent.Kind.WITHDRAW)
    assert (event.actor_kind, event.actor_ref, event.action_id) == ("uaid", DELETER, message["action_id"])
    assert (event.vault_key, event.reason) == (deletion.vault_key, "consent_withdrawn")


def test_the_enrollers_own_delete_is_recorded_as_theirs(vector, provider):
    send(vector, provider, delete_of(first_key(), ENROLLER), "2027-01-15T09:10:00.000Z")
    assert Deletion.objects.get().by_enroller is True


def test_a_later_verify_is_withdrawn_unscored(vector, provider, monkeypatch):
    run_step(vector, DELETE, provider)
    monkeypatch.setattr(StubPalmMatcher, "score", lambda *args: pytest.fail("a withdrawn entry was scored"))
    (answer,) = run_step(vector, VERIFY, provider)
    assert results([answer]) == [("verify", "rejected", "ENTRY_WITHDRAWN")]


def test_a_delete_discards_verifies_parked_for_their_model(vector, provider):
    """Until V2 registers a model, every verify parks for it; a delete discards them unscored."""
    RegisteredModel.objects.all().delete()
    assert run_step(vector, VERIFY, provider) == []
    assert InboxAction.objects.get(state="parked").waiting_for == "model"
    messages = run_step(vector, DELETE, provider)
    assert sorted(results(messages)) == [("delete", "ok", None), ("verify", "rejected", "ENTRY_WITHDRAWN")]
    assert not InboxAction.objects.filter(envelope__isnull=False).exists()


def test_a_delete_naming_another_case_leaves_the_entry(vector, provider):
    (answer,) = send(vector, provider, delete_of(first_key(), **another_case()), "2027-01-15T09:10:00.000Z")
    assert results([answer]) == [("delete", "rejected", "CASE_MISMATCH")]
    assert Entry.objects.get().status == "active"
    assert not Deletion.objects.exists()


def test_a_second_delete_is_recorded_and_the_entry_stays_withdrawn(vector, provider):
    run_step(vector, DELETE, provider)
    (answer,) = send(vector, provider, delete_of(first_key(), ENROLLER), "2027-01-15T12:00:00.000Z")
    assert results([answer]) == [("delete", "ok", None)]
    assert Deletion.objects.count() == 2
    assert LogEvent.objects.filter(kind=LogEvent.Kind.WITHDRAW).count() == 2
    entry = Entry.objects.get()
    # The purge still comes 72 hours after the first: the earliest standing delete.
    assert (entry.status, entry.purge_after) == ("withdrawn", at("2027-01-15T09:02:00.000Z") + timedelta(hours=72))


def test_a_second_delete_naming_another_case_is_still_refused(vector, provider):
    run_step(vector, DELETE, provider)
    (answer,) = send(vector, provider, delete_of(first_key(), **another_case()), "2027-01-15T09:10:00.000Z")
    assert results([answer]) == [("delete", "rejected", "CASE_MISMATCH")]
    assert Deletion.objects.count() == 1


def test_a_pre_tombstone_is_recorded_with_no_enroller(provider):
    vector = scenario("ooo-delete-before-enrol-same-case")
    seed_vault(vector, provider)
    for step in range(len(vector["steps"])):
        run_step(vector, step, provider)
    deletion = Deletion.objects.get()
    assert (deletion.pre_tombstoned, deletion.by_enroller) == (True, None)
    assert Entry.objects.get().status == "pre_tombstone"
    assert LogEvent.objects.filter(kind=LogEvent.Kind.PRE_TOMBSTONE).count() == 1


def test_the_delete_reasons_are_the_protocols():
    common = json.loads((resources.schemas_dir() / "common.schema.json").read_text())
    assert set(DeleteReason.values) == set(common["$defs"]["delete_reason"]["enum"])


# The delete rate limit, per submitter (D36, D53)


def test_a_submitters_delete_over_the_hourly_limit_is_held(vector, provider, captured_logs):
    second = enrol_another(vector, provider)
    first = send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    assert results(first) == [("delete", "ok", None)]
    held = delete_of(second)
    assert send(vector, provider, held, "2027-01-15T09:20:00.000Z", limits=limits(1)) == []
    row = InboxAction.objects.get(action_id=held["action_id"])
    assert (row.state, row.status, row.envelope is not None) == ("held", None, True)
    entry = Entry.objects.get(vault_key=second)
    assert (entry.status, entry.purge_after) == ("withdrawn", None)
    assert Deletion.objects.get(vault_key=second).is_held
    hold = LogEvent.objects.get(kind=LogEvent.Kind.HOLD)
    assert (hold.action_id, hold.vault_key) == (held["action_id"], second)
    assert [r["action_id"] for r in captured_logs.records if r["event"] == "delete.held"] == [held["action_id"]]


def test_the_hour_is_rolling_not_by_the_clock(vector, provider):
    second, third = enrol_another(vector, provider), enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:50:00.000Z", limits=limits(1))
    # 10:10 is another clock hour, but within the rolling hour of 09:50.
    assert send(vector, provider, delete_of(second), "2027-01-15T10:10:00.000Z", limits=limits(1)) == []
    # 10:50:01 is more than an hour after 09:50, but not after the held 10:10, which counts.
    assert send(vector, provider, delete_of(third), "2027-01-15T10:50:01.000Z", limits=limits(1)) == []


def test_another_submitters_deletes_dont_count(vector, provider):
    second = enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    other = send(vector, provider, delete_of(second, OTHER), "2027-01-15T09:20:00.000Z", limits=limits(1))
    assert results(other) == [("delete", "ok", None)]


def test_repeated_deletes_still_count(vector, provider):
    second = enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(2))
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:11:00.000Z", limits=limits(2))  # a repeat
    assert send(vector, provider, delete_of(second), "2027-01-15T09:12:00.000Z", limits=limits(2)) == []


def test_a_non_enrollers_deletes_over_the_daily_limit_are_held(vector, provider):
    second, third = enrol_another(vector, provider), enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(10, 1))
    assert send(vector, provider, delete_of(second), "2027-01-15T12:10:00.000Z", limits=limits(10, 1)) == []
    # The enroller's own delete isn't a non-enroller's.
    own = send(vector, provider, delete_of(third, ENROLLER), "2027-01-15T12:20:00.000Z", limits=limits(10, 1))
    assert results(own) == [("delete", "ok", None)]


def test_a_held_delete_discards_the_keys_parked_verifies(vector, provider):
    second = enrol_another(vector, provider)
    RegisteredModel.objects.all().delete()
    verify = resealed(VECTOR, VERIFY, action_id=f"uk-1-{DELETER}-{uuid.uuid4()}", vault_key=second)
    assert send(vector, provider, verify, "2027-01-15T09:05:00.000Z") == []
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    answered = send(vector, provider, delete_of(second), "2027-01-15T09:20:00.000Z", limits=limits(1))
    assert results(answered) == [("verify", "rejected", "ENTRY_WITHDRAWN")]


def test_pre_tombstones_count_and_can_be_held(vector, provider):
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    no_entry = f"uk-1-{ENROLLER}-{uuid.uuid4()}"
    assert send(vector, provider, delete_of(no_entry), "2027-01-15T09:20:00.000Z", limits=limits(1)) == []
    deletion = Deletion.objects.get(vault_key=no_entry)
    assert (deletion.pre_tombstoned, deletion.is_held) == (True, True)
    assert Entry.objects.get(vault_key=no_entry).status == "pre_tombstone"


def test_a_refused_delete_doesnt_count(vector, provider):
    second = enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key(), **another_case()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    allowed = send(vector, provider, delete_of(second), "2027-01-15T09:20:00.000Z", limits=limits(1))
    assert results(allowed) == [("delete", "ok", None)]


def test_two_deletes_racing_on_two_workers_cant_both_slip_under_the_limit(committing_db, tmp_path, monkeypatch):
    """The first worker pauses after counting, holding the submitter's lock; the test goes on only
    once PostgreSQL shows the second waiting for that lock, so it fails if the lock is gone."""
    provider = LocalKeyProvider(tmp_path / "keys")
    vector = scenario(VECTOR)
    seed_vault(vector, provider)
    run_step(vector, ENROL, provider)
    second = enrol_another(vector, provider)
    for message in (delete_of(first_key()), delete_of(second)):
        intake.ingest(body(message), message_id=MESSAGE_ID)
    when = at("2027-01-15T09:10:00.000Z")
    paused, release_it, errors = threading.Event(), threading.Event(), []
    real = deletes._over_limit

    def hold(*args):
        over = real(*args)
        paused.set()
        release_it.wait(timeout=10)
        return over

    monkeypatch.setattr(deletes, "_over_limit", hold)

    def work(pk):
        try:
            actions.process(pk, Context(provider=provider, clock=lambda: when, limits=limits(1)))
        except Exception as error:  # noqa: BLE001 - reported by the assertion below
            errors.append(error)
        finally:
            connection.close()

    pks = list(InboxAction.objects.filter(action_type__isnull=True).order_by("pk").values_list("pk", flat=True))
    threads = [threading.Thread(target=work, args=(pk,)) for pk in pks]
    threads[0].start()
    assert paused.wait(timeout=10)
    threads[1].start()
    try:
        assert waiting_for_an_advisory_lock(), "the second delete never waited for the submitter's lock"
    finally:
        release_it.set()
        for thread in threads:
            thread.join(timeout=20)
    assert errors == []
    assert sorted(InboxAction.objects.filter(pk__in=pks).values_list("state", flat=True)) == ["final", "held"]


# The purge, 72 hours after a delete (D36)


@pytest.fixture
def held(vector, provider):
    """DELETER's second delete, held over a limit of one per hour; its action ID and vault key."""
    second = enrol_another(vector, provider)
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    message = delete_of(second)
    send(vector, provider, message, "2027-01-15T09:20:00.000Z", limits=limits(1))
    return message["action_id"], second


def test_an_entry_keeps_its_key_material_until_its_72_hours_pass(vector, provider):
    run_step(vector, DELETE, provider)
    deleted_at = at(vector["steps"][DELETE]["at"])
    assert deletes.purge_due(deleted_at + timedelta(hours=72) - timedelta(milliseconds=1)) == 0
    assert Entry.objects.get().ciphertext is not None
    assert deletes.purge_due(deleted_at + timedelta(hours=72)) == 1
    entry = Entry.objects.get()
    assert (entry.at_rest_key_id, entry.wrapped_data_key, entry.nonce, entry.ciphertext) == (None, None, None, None)
    assert (entry.status, entry.purged_at) == ("withdrawn", deleted_at + timedelta(hours=72))
    event = LogEvent.objects.get(kind=LogEvent.Kind.PURGE)
    assert (event.actor_kind, event.vault_key) == ("system", entry.vault_key)


def test_a_purged_entry_is_purged_once(vector, provider):
    run_step(vector, DELETE, provider)
    later = at(vector["steps"][DELETE]["at"]) + timedelta(hours=80)
    deletes.purge_due(later)
    assert deletes.purge_due(later) == 0
    assert LogEvent.objects.filter(kind=LogEvent.Kind.PURGE).count() == 1


def test_72_hours_on_no_key_material_is_left_and_the_log_holds_the_delete(vector, provider, settings):
    """04 V1d's done-check, with the log copied to moto's bucket."""
    run_step(vector, DELETE, provider)
    deletes.purge_due(at(vector["steps"][DELETE]["at"]) + timedelta(hours=72))
    with mock_aws():
        s3 = create_log_bucket(settings)
        shipping.ship()
        for kind in (LogEvent.Kind.WITHDRAW, LogEvent.Kind.PURGE):
            event = LogEvent.objects.get(kind=kind)
            s3.head_object(Bucket=settings.VAULT.log_bucket, Key=object_key(event))
    assert not Entry.objects.filter(ciphertext__isnull=False).exists()


def test_a_held_delete_is_never_purged(vector, provider, held):
    _, second = held
    deletes.purge_due(at("2027-02-15T09:00:00.000Z"))
    assert Entry.objects.get(vault_key=second).ciphertext is not None
    assert Entry.objects.get(vault_key=first_key()).ciphertext is None


def test_another_delete_of_a_held_entry_starts_its_purge(vector, provider, held):
    """An admin's delete (D47) or another member's isn't held by someone else's hold."""
    _, second = held
    send(vector, provider, delete_of(second, OTHER), "2027-01-15T10:00:00.000Z", limits=limits(1))
    assert Entry.objects.get(vault_key=second).purge_after == at("2027-01-18T10:00:00.000Z")
    tick(vector, provider, "2027-01-18T10:00:00.000Z")
    assert Entry.objects.get(vault_key=second).ciphertext is None


def test_a_purge_an_hour_late_is_reported(vector, provider, captured_logs):
    run_step(vector, DELETE, provider)
    deadline = at(vector["steps"][DELETE]["at"]) + timedelta(hours=72)
    deletes.report_overdue(deadline + timedelta(minutes=59))
    assert not [r for r in captured_logs.records if r["event"] == "purge.overdue"]
    deletes.report_overdue(deadline + timedelta(hours=1))
    assert [r["count"] for r in captured_logs.records if r["event"] == "purge.overdue"] == [1]
    deletes.purge_due(deadline)
    assert deletes.overdue_purges(deadline + timedelta(days=30)) == 0  # a purged entry is never overdue


def test_a_delete_held_over_7_days_is_reported(vector, provider, held, captured_logs):
    deletes.report_overdue(at("2027-01-22T09:19:00.000Z"))
    assert not [r for r in captured_logs.records if r["event"] == "delete.held_overdue"]
    deletes.report_overdue(at("2027-01-22T09:21:00.000Z"))
    assert [r["count"] for r in captured_logs.records if r["event"] == "delete.held_overdue"] == [1]


# Releasing a held delete, an operator's decision (04 V1d; D36)


def test_a_release_answers_the_held_delete_as_of_when_it_took_effect(vector, provider, held):
    action_id, second = held
    decision = release(action_id)
    (answer,) = tick(vector, provider, "2027-01-15T11:00:00.000Z")
    assert results([answer]) == [("delete", "ok", None)]
    assert answer["result"]["processed_at"] == "2027-01-15T09:20:00.000Z"
    assert Entry.objects.get(vault_key=second).purge_after == at("2027-01-18T09:20:00.000Z")
    assert Deletion.objects.get(action_id=action_id).released_at == at("2027-01-15T11:00:00.000Z")
    run = DecisionRun.objects.get(decision=decision)
    assert (run.outcome, run.finished_at) == ("released", at("2027-01-15T11:00:00.000Z"))
    release_event = LogEvent.objects.get(kind=LogEvent.Kind.RELEASE)
    assert (release_event.actor_kind, release_event.actor_ref) == ("operator", "local")
    assert (release_event.decision_id, release_event.vault_key) == (decision.decision_id, second)
    request = LogEvent.objects.get(kind=LogEvent.Kind.DECISION)
    assert (request.decision_id, request.action_id, request.reason) == (decision.decision_id, action_id, "reviewed")


def test_a_release_after_72_hours_is_purged_at_once(vector, provider, held):
    action_id, second = held
    release(action_id)
    tick(vector, provider, "2027-01-20T09:00:00.000Z")
    entry = Entry.objects.get(vault_key=second)
    assert (entry.purge_after, entry.ciphertext) == (at("2027-01-20T09:00:00.000Z"), None)


def test_a_release_of_a_delete_that_isnt_held_does_nothing(vector, provider, held):
    decision = release(Deletion.objects.get(vault_key=first_key()).action_id)
    assert tick(vector, provider, "2027-01-15T11:00:00.000Z") == []
    assert outcome(decision) == "not_held"


def test_a_release_of_a_held_pre_tombstone_answers_it(vector, provider):
    send(vector, provider, delete_of(first_key()), "2027-01-15T09:10:00.000Z", limits=limits(1))
    no_entry = f"uk-1-{ENROLLER}-{uuid.uuid4()}"
    message = delete_of(no_entry)
    send(vector, provider, message, "2027-01-15T09:20:00.000Z", limits=limits(1))
    decision = release(message["action_id"])
    (answer,) = tick(vector, provider, "2027-01-15T11:00:00.000Z")
    assert (outcome(decision), answer["result"]["status"]) == ("released", "ok")
    assert Entry.objects.get(vault_key=no_entry).status == "pre_tombstone"


def test_a_decision_is_carried_out_once(vector, provider, held):
    release(held[0])
    assert len(tick(vector, provider, "2027-01-15T11:00:00.000Z")) == 1
    assert tick(vector, provider, "2027-01-15T11:01:00.000Z") == []


def test_a_failing_decision_doesnt_stop_the_pass(vector, provider, held, monkeypatch, captured_logs):
    """It is rolled back and logged, the pass goes on, and it is carried out on a later pass."""
    action_id, _ = held
    decision = release(action_id)
    real = decisions._HANDLERS[DecisionKind.RELEASE_HELD_DELETE]
    monkeypatch.setitem(decisions._HANDLERS, DecisionKind.RELEASE_HELD_DELETE, lambda *args: 1 / 0)
    answered = send(vector, provider, delete_of(first_key(), ENROLLER), "2027-01-15T11:00:00.000Z")
    assert results(answered) == [("delete", "ok", None)]  # the inbox's work went on
    assert not DecisionRun.objects.filter(decision=decision).exists()
    assert Deletion.objects.get(action_id=action_id).released_at is None
    failed = [r for r in captured_logs.records if r["event"] == "decision.failed"]
    assert [r["decision_id"] for r in failed] == [str(decision.decision_id)]
    monkeypatch.setitem(decisions._HANDLERS, DecisionKind.RELEASE_HELD_DELETE, real)
    assert len(tick(vector, provider, "2027-01-15T11:01:00.000Z")) == 1
    assert outcome(decision) == "released"


@pytest.mark.parametrize(
    ("delete_id", "reason"),
    [
        ("uk-1-x", "reviewed"),
        (str(uuid.uuid4()), "reviewed"),  # only a device delete is ever held
        (f"uk-1-{DELETER}-{uuid.uuid4()}", "Because"),
        (f"uk-1-{DELETER}-{uuid.uuid4()}", "mistaken_delete"),  # an undo's reason
    ],
)
def test_a_release_request_needs_an_action_id_and_a_listed_reason(delete_id, reason):
    with mock_aws(), pytest.raises(CommandError):
        call_command("vault_release_held", delete_id, reason=reason)
    assert not OperatorDecision.objects.exists()


def test_a_released_delete_is_no_longer_reported(vector, provider, held):
    release(held[0])
    tick(vector, provider, "2027-01-22T09:30:00.000Z")
    assert deletes.held_too_long(at("2027-02-22T09:30:00.000Z")) == 0


# Undoing a delete, an operator's decision (04 V1d; D36, D47, D53)


def reinstated(messages: list[dict]) -> list[dict]:
    return [m for m in messages if m["type"] == "entry_reinstated"]


def test_an_undo_puts_the_entry_back_and_tells_personalid(vector, provider):
    run_step(vector, DELETE, provider)
    delete = delivered(VECTOR, DELETE)
    decision = undo(delete["action_id"])
    (message,) = tick(vector, provider, "2027-01-16T09:00:00.000Z")
    assert message == {
        "ver": 1,
        "type": "entry_reinstated",
        "vault_id": Entry.objects.get().vault.vault_id,
        "vault_key": first_key(),
        "undone": delete["action_id"],
        "occurred_at": "2027-01-16T09:00:00.000Z",
    }
    entry = Entry.objects.get()
    assert (entry.status, entry.withdrawn_at, entry.purge_after) == ("active", None, None)
    assert Deletion.objects.get().undone_at == at("2027-01-16T09:00:00.000Z")
    assert outcome(decision) == "undone"
    event = LogEvent.objects.get(kind=LogEvent.Kind.UNDO)
    assert (event.decision_id, event.action_id) == (decision.decision_id, delete["action_id"])
    assert event.reason == "mistaken_delete"


def test_after_an_undo_the_entry_matches_again(vector, provider):
    run_step(vector, DELETE, provider)
    undo(delivered(VECTOR, DELETE)["action_id"])
    tick(vector, provider, "2027-01-15T09:02:30.000Z")
    (answer,) = run_step(vector, VERIFY, provider)
    assert results([answer]) == [("verify", "ok", None)]


def test_undoing_one_delete_leaves_the_entry_withdrawn_while_another_stands(vector, provider):
    """V1d's review: a member's delete, then the enroller's own. Undoing the first must not reverse
    the second."""
    run_step(vector, DELETE, provider)
    genuine = delete_of(first_key(), ENROLLER)
    send(vector, provider, genuine, "2027-01-15T12:00:00.000Z")
    decision = undo(delivered(VECTOR, DELETE)["action_id"])
    assert tick(vector, provider, "2027-01-16T09:00:00.000Z") == []  # no entry_reinstated
    assert outcome(decision) == "still_deleted"
    entry = Entry.objects.get()
    assert (entry.status, entry.purge_after) == ("withdrawn", at("2027-01-18T12:00:00.000Z"))
    (answer,) = run_step(vector, VERIFY, provider)
    assert results([answer]) == [("verify", "rejected", "ENTRY_WITHDRAWN")]
    # Undoing the other too reinstates it, naming that one.
    undo(genuine["action_id"])
    (message,) = tick(vector, provider, "2027-01-16T09:01:00.000Z")
    assert (message["undone"], Entry.objects.get().status) == (genuine["action_id"], "active")


def test_an_undo_at_72_hours_is_too_late(vector, provider):
    run_step(vector, DELETE, provider)
    decision = undo(delivered(VECTOR, DELETE)["action_id"])
    assert tick(vector, provider, "2027-01-18T09:02:00.000Z") == []
    assert outcome(decision) == "window_closed"
    assert Entry.objects.get().purged_at is not None


def test_an_undo_a_moment_before_72_hours_wins_over_the_purge(vector, provider):
    """The pass's own step list (`loop.process`) runs decisions before the purge."""
    run_step(vector, DELETE, provider)
    undo(delivered(VECTOR, DELETE)["action_id"])
    assert len(tick(vector, provider, "2027-01-18T09:01:59.999Z")) == 1
    entry = Entry.objects.get()
    assert (entry.status, entry.ciphertext is not None) == ("active", True)


def test_an_undo_after_the_purge_is_refused(vector, provider):
    run_step(vector, DELETE, provider)
    deletes.purge_due(at(vector["steps"][DELETE]["at"]) + timedelta(hours=72))
    decision = undo(delivered(VECTOR, DELETE)["action_id"])
    assert tick(vector, provider, "2027-01-16T09:00:00.000Z") == []
    assert outcome(decision) == "purged"


def test_an_undo_of_an_unknown_delete_does_nothing(vector, provider):
    decision = undo(f"uk-1-{DELETER}-{uuid.uuid4()}")
    assert tick(vector, provider, "2027-01-16T09:00:00.000Z") == []
    assert outcome(decision) == "not_deleted"


def test_an_undo_of_a_held_delete_answers_it_then_reinstates_it(vector, provider, held):
    action_id, second = held
    undo(action_id)
    answer, message = tick(vector, provider, "2027-01-25T09:00:00.000Z")  # held 10 days: still undoable
    assert (answer["type"], answer["result"]["status"], answer["result"]["processed_at"]) == (
        "action_result",
        "ok",
        "2027-01-15T09:20:00.000Z",
    )
    assert (message["type"], message["occurred_at"]) == ("entry_reinstated", "2027-01-25T09:00:00.000Z")
    entry = Entry.objects.get(vault_key=second)
    assert (entry.status, entry.ciphertext is not None) == ("active", True)
    deletion = Deletion.objects.get(action_id=action_id)
    assert (deletion.released_at, deletion.undone_at) == (None, at("2027-01-25T09:00:00.000Z"))


@pytest.fixture
def admin_pre_tombstone(provider):
    """The `ooo-admin-delete-before-enrol` vector's admin delete, before its enrolment."""
    vector = scenario("ooo-admin-delete-before-enrol")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    return vector


def test_an_undo_of_an_admin_delete_names_its_command(provider, admin_pre_tombstone):
    vector = admin_pre_tombstone
    undo(vector["steps"][0]["deliver"]["command_id"])
    (message,) = tick(vector, provider, "2027-01-15T09:01:30.000Z")
    assert message["undone"] == vector["steps"][0]["deliver"]["command_id"]


def test_an_undone_pre_tombstone_lets_the_enrolment_in(provider, admin_pre_tombstone):
    vector = admin_pre_tombstone
    undo(vector["steps"][0]["deliver"]["command_id"])
    tick(vector, provider, "2027-01-15T09:01:30.000Z")
    assert not Entry.objects.exists()
    (answer,) = run_step(vector, 1, provider)
    assert results([answer]) == [("enroll", "ok", None)]
    assert Entry.objects.get().status == "active"


def test_a_pre_tombstones_undo_window_is_72_hours(provider, admin_pre_tombstone):
    vector = admin_pre_tombstone
    decision = undo(vector["steps"][0]["deliver"]["command_id"])
    assert tick(vector, provider, "2027-01-18T09:01:00.000Z") == []
    assert outcome(decision) == "window_closed"


def test_a_pre_tombstone_that_discarded_an_enrolment_cant_be_undone(provider, admin_pre_tombstone):
    vector = admin_pre_tombstone
    run_step(vector, 1, provider)  # the enrolment, discarded as ENTRY_WITHDRAWN
    decision = undo(vector["steps"][0]["deliver"]["command_id"])
    assert tick(vector, provider, "2027-01-15T09:03:00.000Z") == []
    assert outcome(decision) == "enrolment_discarded"
    assert Entry.objects.get().status == "pre_tombstone"


def test_a_pre_tombstone_that_discarded_another_cases_enrolment_cant_be_undone(provider):
    vector = scenario("ooo-delete-before-enrol-other-case")
    seed_vault(vector, provider)
    for step in range(len(vector["steps"])):
        run_step(vector, step, provider)  # the enrolment, discarded as CASE_MISMATCH
    deletion = Deletion.objects.get()
    decision = undo(deletion.ref)
    assert tick(vector, provider, vector["steps"][-1]["at"]) == []
    assert outcome(decision) == "enrolment_discarded"


def test_an_admin_delete_command_is_undone_by_its_id(vector, provider):
    entry = Entry.objects.get()
    names = {"vault_id": entry.vault.vault_id, "application_id": entry.vault.applications.get().application_id}
    message = command("delete_entry", {**names, "vault_key": entry.vault_key, "reason": "other"})
    send(vector, provider, message, "2027-01-15T09:10:00.000Z")
    undo(message["command_id"])
    (reinstate,) = tick(vector, provider, "2027-01-15T09:20:00.000Z")
    assert reinstate["undone"] == message["command_id"]


def test_undone_deletes_still_count_toward_the_limit(vector, provider):
    second = enrol_another(vector, provider)
    first = delete_of(first_key())
    send(vector, provider, first, "2027-01-15T09:10:00.000Z", limits=limits(1))
    undo(first["action_id"])
    tick(vector, provider, "2027-01-15T09:11:00.000Z")
    assert send(vector, provider, delete_of(second), "2027-01-15T09:12:00.000Z", limits=limits(1)) == []


@pytest.mark.parametrize(
    ("delete_id", "reason"),
    [("not-an-id", "mistaken_delete"), (f"uk-1-{DELETER}-{uuid.uuid4()}", "reviewed")],  # a release's reason
)
def test_an_undo_request_needs_a_delete_id_and_a_listed_reason(delete_id, reason):
    with mock_aws(), pytest.raises(CommandError):
        call_command("vault_undo_delete", delete_id, reason=reason)
    assert not OperatorDecision.objects.exists()

"""The data model's invariants. Each refusal is checked against the constraint or trigger that made it,
so a test can't pass because some other rule happened to fire."""

import datetime
import uuid

import pytest
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.utils import timezone

from identity_vault.core.models import (
    AppendOnlyViolation,
    Application,
    DecisionRun,
    Deletion,
    Entry,
    FlagNotice,
    InboxAction,
    InboxCommand,
    KeyRecord,
    LogEvent,
    OperatorDecision,
    RegisteredModel,
    Vault,
)

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_" + "c" * 26
UAID = "k3f9q2abcd"
VAULT_KEY = f"uk-1-{UAID}-0f8fad5b-d9cb-469f-a165-70867728950e"
ENROL_ID = f"uk-1-{UAID}-7c9e6679-7425-40de-944b-e07fc1f90ae7"
AT_REST_KID = f"{VAULT_ID}:r1"


@pytest.fixture
def vault():
    vault = Vault.objects.create(vault_id=VAULT_ID)
    KeyRecord.objects.create(vault=vault, kid=AT_REST_KID, kind=KeyRecord.Kind.AT_REST, number=1)
    return vault


def active_entry(vault, **overrides) -> Entry:
    fields = {
        "vault": vault,
        "vault_key": VAULT_KEY,
        "status": Entry.Status.ACTIVE,
        "case_id": "case-1",
        "consent_ref": "palm-consent-v1",
        "enrolled_by_uaid": UAID,
        "enrol_action_id": ENROL_ID,
        "modality": Entry.Modality.PALM,
        "model_sha256": "a" * 64,
        "hand": Entry.Hand.LEFT,
        "strategy": "palm.enrol.v1",
        "at_rest_key_id": AT_REST_KID,
        "wrapped_data_key": b"w",
        "nonce": b"n",
        "ciphertext": b"c",
    }
    fields.update(overrides)
    return Entry(**fields)


def pre_tombstone(vault, **overrides) -> Entry:
    fields = {
        "vault": vault,
        "vault_key": VAULT_KEY,
        "status": Entry.Status.PRE_TOMBSTONE,
        "deleted_at": timezone.now(),
    }
    return Entry(**{**fields, **overrides})


def withdrawn(vault, **overrides) -> Entry:
    now = timezone.now()
    withdrawal = {
        "status": Entry.Status.WITHDRAWN,
        "withdrawn_at": now,
        "purge_after": now + datetime.timedelta(hours=72),
    }
    return active_entry(vault, **{**withdrawal, **overrides})


def assert_refused(row, constraint: str) -> None:
    with pytest.raises(IntegrityError) as raised, transaction.atomic():
        row.save()
    assert raised.value.__cause__.diag.constraint_name == constraint


@pytest.mark.parametrize("vault_id", ["vlt_short", "vlt_" + "C" * 26, "vlt_" + "c" * 25 + "\n", "vlt_" + "u" * 26])
def test_a_vault_id_must_have_its_format(vault_id):
    assert_refused(Vault(vault_id=vault_id), "vault_id_format")


def test_a_removed_vault_needs_its_removal_time(vault):
    vault.state = Vault.State.REMOVED
    assert_refused(vault, "vault_removed_at_iff_removed")
    vault.removed_at = timezone.now()
    vault.save()


def test_an_unknown_state_is_refused():
    assert_refused(Vault(vault_id=VAULT_ID, state="paused"), "vault_state_known")


def test_each_entry_shape_saves(vault):
    active_entry(vault).save()
    withdrawn(vault, vault_key=ENROL_ID).save()
    pre_tombstone(vault, vault_key=f"uk-1-{UAID}-1b4e28ba-2fa1-41d2-883f-0016d3cca427").save()


def test_one_entry_per_vault_key(vault):
    active_entry(vault).save()
    assert_refused(active_entry(vault), "entry_unique_vault_key")


@pytest.mark.parametrize(
    "vault_key",
    [
        "uk-1-" + "0" * 47,  # shaped like nothing
        VAULT_KEY.upper(),
        VAULT_KEY + "\n",
        VAULT_KEY.replace("-469f-", "-369f-"),  # not a version-4 UUID
    ],
)
def test_a_vault_key_must_be_a_uk1_id(vault, vault_key):
    assert_refused(active_entry(vault, vault_key=vault_key), "entry_formats")


@pytest.mark.parametrize(
    ("field", "value"), [("enrolled_by_uaid", "K3F9Q2ABCD"), ("model_sha256", "A" * 64), ("enrol_action_id", "x")]
)
def test_enrolment_fields_must_have_their_formats(vault, field, value):
    assert_refused(active_entry(vault, **{field: value}), "entry_formats")


@pytest.mark.parametrize(("field", "value"), [("status", "deleted"), ("hand", "both"), ("modality", "face")])
def test_unknown_choices_are_refused(vault, field, value):
    assert_refused(active_entry(vault, **{field: value}), "entry_choices_known")


@pytest.mark.parametrize(
    "missing",
    [
        "case_id",
        "consent_ref",
        "enrolled_by_uaid",
        "enrol_action_id",
        "modality",
        "model_sha256",
        "hand",
        "strategy",
    ],
)
def test_an_active_entry_needs_its_whole_enrolment(vault, missing):
    assert_refused(active_entry(vault, **{missing: None}), "entry_active_shape")


def test_an_active_entry_has_no_withdrawal_times(vault):
    assert_refused(active_entry(vault, withdrawn_at=timezone.now()), "entry_active_shape")


def test_key_material_is_all_present_or_all_gone(vault):
    # A withdrawn entry, so only this constraint applies (PostgreSQL reports the first by name).
    assert_refused(withdrawn(vault, nonce=None), "entry_key_material_together")
    assert_refused(withdrawn(vault, at_rest_key_id=None), "entry_key_material_together")


def test_a_withdrawn_entry_needs_its_withdrawal_time(vault):
    assert_refused(withdrawn(vault, withdrawn_at=None), "entry_withdrawn_shape")


def test_a_held_delete_leaves_its_entry_with_no_purge_time(vault):
    withdrawn(vault, purge_after=None).save()


def test_a_held_delete_cant_be_purged(vault):
    keys_gone = {"at_rest_key_id": None, "wrapped_data_key": None, "nonce": None, "ciphertext": None}
    assert_refused(withdrawn(vault, purge_after=None, purged_at=timezone.now(), **keys_gone), "entry_purged_shape")


@pytest.mark.parametrize(
    "extra", [{"hand": "left"}, {"model_sha256": "a" * 64}, {"consent_ref": "c"}, {"withdrawn_at": timezone.now()}]
)
def test_a_pre_tombstone_has_no_enrolment(vault, extra):
    assert_refused(pre_tombstone(vault, **extra), "entry_pre_tombstone_shape")


def test_a_pre_tombstone_with_keys_is_refused(vault):
    assert_refused(
        pre_tombstone(vault, at_rest_key_id=AT_REST_KID, wrapped_data_key=b"w", nonce=b"n", ciphertext=b"c"),
        "entry_pre_tombstone_shape",
    )


def test_a_pre_tombstone_may_have_no_case(vault):
    pre_tombstone(vault).save()


def test_a_pre_tombstone_needs_its_delete_time(vault):
    assert_refused(pre_tombstone(vault, deleted_at=None), "entry_pre_tombstone_shape")


@pytest.mark.parametrize("extra", [{"deleted_at": timezone.now()}, {"delete_action_id": ENROL_ID}])
def test_an_active_entry_has_no_delete(vault, extra):
    assert_refused(active_entry(vault, **extra), "entry_active_shape")


@pytest.mark.parametrize(("field", "value"), [("case_id", "case 1"), ("delete_action_id", "uk-1-x")])
def test_a_pre_tombstones_fields_must_have_their_formats(vault, field, value):
    assert_refused(pre_tombstone(vault, **{field: value}), "entry_formats")


def test_a_purged_entry_has_no_keys(vault):
    assert_refused(withdrawn(vault, purged_at=timezone.now()), "entry_purged_shape")
    withdrawn(
        vault, purged_at=timezone.now(), at_rest_key_id=None, wrapped_data_key=None, nonce=None, ciphertext=None
    ).save()


@pytest.fixture
def log_event(vault):
    return LogEvent.objects.create(
        vault=vault,
        kind=LogEvent.Kind.PRE_TOMBSTONE,
        actor_kind=LogEvent.ActorKind.UAID,
        actor_ref=UAID,
        vault_key=VAULT_KEY,
        case_id="case-1",
    )


@pytest.mark.parametrize(
    ("kind", "constraint"),
    [
        (LogEvent.Kind.ACTION, "log_event_kind_shape"),
        (LogEvent.Kind.COMMAND, "log_event_kind_shape"),
        (LogEvent.Kind.FLAG, "log_event_kind_shape"),
        ("rumour", "log_event_choices_known"),
    ],
)
def test_a_log_event_names_what_its_kind_needs(vault, kind, constraint):
    assert_refused(LogEvent(vault=vault, kind=kind, actor_kind="system", actor_ref="system"), constraint)


def test_the_database_stamps_the_time_and_clears_shipped_at(vault):
    before = timezone.now()
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO core_logevent (event_id, occurred_at, shipped_at, kind, actor_kind, actor_ref)"
            " VALUES (%s, %s, %s, 'purge', 'system', 'system') RETURNING occurred_at, shipped_at",
            [uuid.uuid4(), datetime.datetime(2001, 1, 1, tzinfo=datetime.UTC), timezone.now()],
        )
        occurred_at, shipped_at = cursor.fetchone()
    assert occurred_at >= before - datetime.timedelta(seconds=5)
    assert shipped_at is None


def test_the_log_refuses_changes_through_django(log_event):
    log_event.kind = LogEvent.Kind.WITHDRAW
    for attempt in (
        log_event.save,
        log_event.delete,
        LogEvent.objects.all().delete,
        lambda: LogEvent.objects.update(kind=LogEvent.Kind.UNDO),
    ):
        with pytest.raises(AppendOnlyViolation):
            attempt()


def refused_in_database(sql: str, params=()) -> DatabaseError:
    with pytest.raises(DatabaseError) as raised, transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(sql, params)
    return raised.value


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE core_logevent SET kind = 'undo' WHERE id = %s",
        "UPDATE core_logevent SET case_id = NULL WHERE id = %s",
        "DELETE FROM core_logevent WHERE id = %s",
    ],
)
def test_the_log_refuses_changes_in_the_database(log_event, sql):
    error = refused_in_database(sql, [log_event.pk])
    assert "append-only" in str(error)
    assert LogEvent.objects.get(pk=log_event.pk).kind == LogEvent.Kind.PRE_TOMBSTONE


def test_the_log_refuses_truncation(log_event):
    # Run the deferred foreign-key checks first: PostgreSQL won't truncate with them pending.
    with connection.cursor() as cursor:
        cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    error = refused_in_database("TRUNCATE core_logevent")
    assert "append-only" in str(error)


def test_shipped_at_is_set_once(log_event):
    assert LogEvent.objects.filter(pk=log_event.pk).update(shipped_at=timezone.now()) == 1
    refused_in_database("UPDATE core_logevent SET shipped_at = now() WHERE id = %s", [log_event.pk])


def test_a_worker_login_that_does_not_own_the_table_cannot_get_around_the_triggers(log_event):
    """A login that isn't the table's owner can't change the log, even with UPDATE on every column.

    The worker's login (04 I1a) gets less than this (UPDATE on `shipped_at` only); the broad grant
    here makes the triggers, not a missing privilege, the thing that refuses the update.
    """
    role = f"vault_worker_{uuid.uuid4().hex[:12]}"
    with connection.cursor() as cursor:
        # Rolled back with the test's transaction, like everything else here.
        cursor.execute(f"CREATE ROLE {role}")
        cursor.execute(f"GRANT SELECT, INSERT, UPDATE ON core_logevent TO {role}")
        cursor.execute(f"CREATE SCHEMA {role}_shadow AUTHORIZATION {role}")
        cursor.execute(f"SET ROLE {role}")
        try:
            # A function shadowing the one the trigger uses changes nothing: its search_path is pinned.
            cursor.execute(
                f"CREATE FUNCTION {role}_shadow.to_jsonb(anyelement) RETURNS jsonb"
                " LANGUAGE sql AS $$ SELECT '{}'::jsonb $$"
            )
            cursor.execute(f"SET search_path = {role}_shadow, public")
            error = refused_in_database("UPDATE core_logevent SET kind = 'undo' WHERE id = %s", [log_event.pk])
            assert "append-only" in str(error)
            refused_in_database("DELETE FROM core_logevent WHERE id = %s", [log_event.pk])
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            refused_in_database("TRUNCATE core_logevent")
            refused_in_database("ALTER TABLE core_logevent DISABLE TRIGGER core_logevent_append_only")
        finally:
            cursor.execute("RESET search_path")
            cursor.execute("RESET ROLE")
    assert LogEvent.objects.get(pk=log_event.pk).kind == LogEvent.Kind.PRE_TOMBSTONE


def test_an_action_log_event_needs_only_its_envelope_digest(vault):
    """An ID that hasn't passed the ID loop stays out of the log; the digest always names the action."""
    LogEvent.objects.create(
        vault=vault, kind=LogEvent.Kind.ACTION, actor_kind="uaid", actor_ref=UAID, envelope_sha256="e" * 64
    )
    event = LogEvent(vault=vault, kind=LogEvent.Kind.ACTION, actor_kind="uaid", actor_ref=UAID, action_id=VAULT_KEY)
    assert_refused(event, "log_event_kind_shape")
    event = LogEvent(vault=vault, kind="action", actor_kind="uaid", actor_ref=UAID, envelope_sha256="E" * 64)
    assert_refused(event, "log_event_formats")


def inbox_action(**overrides) -> InboxAction:
    fields = {
        "action_id": ENROL_ID,
        "submitter_uaid": UAID,
        "received_at": timezone.now(),
        "envelope_sha256": "e" * 64,
        "envelope": "a.b.c.d.e",
    }
    return InboxAction(**{**fields, **overrides})


def final(**overrides) -> dict:
    fields = {"state": "final", "envelope": None, "status": "ok", "result": {"status": "ok"}}
    return {**fields, "processed_at": timezone.now(), **overrides}


HELD = {"state": "held", "action_type": "delete", "vault_key": VAULT_KEY, "application_id": "app_" + "c" * 26}


def test_each_inbox_action_shape_saves(vault):
    inbox_action().save()
    inbox_action(action_id="ab-12-anything", **final(status="rejected", code="ID_SCHEME_UNKNOWN")).save()
    parked = {"state": "parked", "waiting_for": "enrolment", "vault": vault, "vault_key": VAULT_KEY}
    inbox_action(action_id=f"uk-1-{UAID}-1b4e28ba-2fa1-41d2-883f-0016d3cca427", **parked).save()
    # A held delete keeps its envelope and has no result until it is released or undone.
    inbox_action(action_id=f"uk-1-{UAID}-6ba7b810-9dad-41d1-80b4-00c04fd430c8", vault=vault, **HELD).save()


@pytest.mark.parametrize("missing", ["vault", "vault_key", "application_id"])
def test_a_held_action_is_a_checked_delete(vault, missing):
    assert_refused(inbox_action(**{"vault": vault, **HELD, missing: None}), "inbox_action_held_shape")
    assert_refused(inbox_action(vault=vault, **{**HELD, "action_type": "verify"}), "inbox_action_held_shape")


def test_an_action_id_is_kept_once(vault):
    inbox_action().save()
    with pytest.raises(IntegrityError), transaction.atomic():
        inbox_action().save()


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"action_id": "not an id"}, "inbox_action_formats"),
        ({"action_id": "UK-1-x"}, "inbox_action_formats"),
        ({"envelope_sha256": "E" * 64}, "inbox_action_formats"),
        ({"case_id": "a case"}, "inbox_action_formats"),
        ({"state": "lost"}, "inbox_action_choices_known"),
        ({"envelope": None}, "inbox_action_envelope_until_final"),
        (final(envelope="a.b.c.d.e"), "inbox_action_envelope_until_final"),
        ({"waiting_for": "enrolment"}, "inbox_action_parked_shape"),
        ({"state": "parked", "waiting_for": "enrolment"}, "inbox_action_parked_shape"),
        ({"status": "ok"}, "inbox_action_final_shape"),
        (final(result=None), "inbox_action_final_shape"),
        (final(status="rejected"), "inbox_action_code_iff_rejected"),
        (final(code="RECORD_INVALID"), "inbox_action_code_iff_rejected"),
        (final(status="error", code="X"), "inbox_action_code_iff_rejected"),
    ],
)
def test_an_inbox_action_is_refused_out_of_shape(vault, overrides, constraint):
    assert_refused(inbox_action(**overrides), constraint)


def command_final(**overrides) -> dict:
    return {"state": "final", "status": "ok", "result": {}, "processed_at": timezone.now(), **overrides}


def inbox_command(**overrides) -> InboxCommand:
    fields = {
        "command_id": uuid.uuid4(),
        "command": "create_vault",
        "issued_at": timezone.now(),
        "issued_by_kind": "personalid_admin",
        "issued_by_ref": "42",
        "message": {"type": "command"},
    }
    return InboxCommand(**{**fields, **overrides})


def test_an_inbox_command_saves_and_is_kept_once():
    command = inbox_command()
    command.save()
    inbox_command(**command_final(), command_id=uuid.uuid4()).save()
    with pytest.raises(IntegrityError), transaction.atomic():
        inbox_command(command_id=command.command_id).save()


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"issued_by_ref": "jane"}, "inbox_command_formats"),
        ({"issued_by_ref": "0"}, "inbox_command_formats"),
        ({"command": "Delete"}, "inbox_command_formats"),
        ({"state": "parked"}, "inbox_command_choices_known"),
        ({"issued_by_kind": "operator"}, "inbox_command_choices_known"),
        (command_final(status="rejected"), "inbox_command_code_iff_rejected"),
    ],
)
def test_an_inbox_command_is_refused_out_of_shape(overrides, constraint):
    assert_refused(inbox_command(**overrides), constraint)


def flag_notice(**overrides) -> FlagNotice:
    fields = {
        "flag_id": uuid.uuid4(),
        "code": "ID_COLLISION",
        "vault_id": VAULT_ID,
        "application_id": "app_" + "a" * 26,
        "submitter_uaid": UAID,
        "received_at": timezone.now(),
        "action_type": "enroll",
        "envelope_sha256": "e" * 64,
    }
    return FlagNotice(**{**fields, **overrides})


def test_a_flag_notice_saves_once():
    notice = flag_notice(action_id="ab-1-anything")
    notice.save()
    with pytest.raises(IntegrityError), transaction.atomic():
        flag_notice(flag_id=notice.flag_id).save()


@pytest.mark.parametrize("overrides", [{"code": "id_collision"}, {"action_type": "peek"}, {"vault_key": "x y"}])
def test_a_flag_notice_is_refused_out_of_shape(overrides):
    assert_refused(flag_notice(**overrides), "flag_notice_formats")


def application(vault, **overrides) -> Application:
    fields = {
        "application_id": "app_" + "a" * 26,
        "vault": vault,
        "id_schemes": ["uk-1"],
        "schemes_issued_at": timezone.now(),
        "created_by_command_id": uuid.uuid4(),
    }
    return Application(**{**fields, **overrides})


def test_an_application_saves_with_its_schemes(vault):
    application(vault, id_schemes=["uk-1", "zz-12"]).save()


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"id_schemes": []}, "application_id_schemes_format"),
        ({"id_schemes": ["UK-1"]}, "application_id_schemes_format"),
        ({"id_schemes": ["uk-1,uk-2"]}, "application_id_schemes_format"),
        ({"application_id": "app_short"}, "application_id_format"),
    ],
)
def test_an_application_is_refused_out_of_shape(vault, overrides, constraint):
    assert_refused(application(vault, **overrides), constraint)


def registered_model(vault, **overrides) -> RegisteredModel:
    fields = {"vault": vault, "model_sha256": "a" * 64, "default_threshold": 0.8, "embedding_dim": 512}
    return RegisteredModel(**{**fields, "model_config": "{}", **overrides})


def test_a_model_is_registered_once_per_vault(vault):
    registered_model(vault).save()
    assert_refused(registered_model(vault), "registered_model_once_per_vault")


@pytest.mark.parametrize(
    "overrides",
    [{"default_threshold": 1.5}, {"default_threshold": float("nan")}, {"embedding_dim": 0}, {"model_sha256": "x"}],
)
def test_a_registered_model_is_refused_out_of_range(vault, overrides):
    assert_refused(registered_model(vault, **overrides), "registered_model_values")


COMMAND_ID = uuid.UUID("9b2f6a3e-5c1d-4e8f-a7b0-3d2c1e0f9a8b")


def device_deletion(vault, **overrides) -> Deletion:
    fields = {
        "vault": vault,
        "vault_key": VAULT_KEY,
        "source": Deletion.Source.DEVICE,
        "action_id": ENROL_ID,
        "submitter_uaid": UAID,
        "by_enroller": True,
        "pre_tombstoned": False,
        "case_id": "case-1",
        "reason": Deletion.Reason.CONSENT_WITHDRAWN,
        "deleted_at": timezone.now(),
    }
    return Deletion(**{**fields, **overrides})


def admin_deletion(vault, **overrides) -> Deletion:
    fields = {
        "vault": vault,
        "vault_key": VAULT_KEY,
        "source": Deletion.Source.ADMIN,
        "command_id": COMMAND_ID,
        "pre_tombstoned": False,
        "reason": Deletion.Reason.OTHER,
        "deleted_at": timezone.now(),
    }
    return Deletion(**{**fields, **overrides})


def test_each_deletion_shape_saves(vault):
    device_deletion(vault, held_at=timezone.now(), released_at=timezone.now()).save()
    other_key = f"uk-1-{UAID}-1b4e28ba-2fa1-41d2-883f-0016d3cca427"
    admin_deletion(vault, vault_key=other_key, pre_tombstoned=True).save()


@pytest.mark.parametrize(
    ("make", "overrides", "constraint"),
    [
        (device_deletion, {"submitter_uaid": None}, "deletion_source_shape"),
        (device_deletion, {"action_id": None}, "deletion_source_shape"),
        (device_deletion, {"command_id": COMMAND_ID}, "deletion_source_shape"),
        (admin_deletion, {"held_at": timezone.now()}, "deletion_source_shape"),
        (admin_deletion, {"submitter_uaid": UAID}, "deletion_source_shape"),
        (admin_deletion, {"by_enroller": False}, "deletion_source_shape"),
        (device_deletion, {"pre_tombstoned": True}, "deletion_enroller_known"),
        (device_deletion, {"released_at": timezone.now()}, "deletion_released_once_held"),
        (device_deletion, {"reason": "bored"}, "deletion_choices_known"),
        (device_deletion, {"source": "operator"}, "deletion_choices_known"),
        (device_deletion, {"vault_key": "uk-1-x"}, "deletion_formats"),
        (device_deletion, {"case_id": "a case"}, "deletion_formats"),
    ],
)
def test_a_deletion_is_refused_out_of_shape(vault, make, overrides, constraint):
    assert_refused(make(vault, **overrides), constraint)


def test_a_vault_key_can_have_several_deletes(vault):
    """An entry stays withdrawn while any of its deletes stands (D53)."""
    device_deletion(vault).save()
    admin_deletion(vault).save()
    assert Deletion.objects.filter(vault_key=VAULT_KEY).standing().count() == 2


def test_which_deletes_stand_and_which_are_held(vault):
    now = timezone.now()
    held = device_deletion(vault, held_at=now)
    held.save()
    assert held.is_held and list(Deletion.objects.held()) == [held]
    Deletion.objects.update(released_at=now)
    held.refresh_from_db()
    assert not held.is_held and not Deletion.objects.held().exists()
    Deletion.objects.update(undone_at=now)
    assert not Deletion.objects.standing().exists()
    assert (held.ref, str(admin_deletion(vault))) == (ENROL_ID, str(COMMAND_ID))


def test_only_a_pre_tombstone_records_a_discarded_enrolment(vault):
    pre_tombstone(vault, discarded_enrolment_at=timezone.now()).save()
    other = f"uk-1-{UAID}-1b4e28ba-2fa1-41d2-883f-0016d3cca427"
    assert_refused(active_entry(vault, vault_key=other, discarded_enrolment_at=timezone.now()), "entry_active_shape")
    assert_refused(withdrawn(vault, vault_key=other, discarded_enrolment_at=timezone.now()), "entry_withdrawn_shape")


def decision(**overrides) -> OperatorDecision:
    fields = {
        "kind": "undo_delete",
        "requested_by": "ops-person",
        "delete_action_id": ENROL_ID,
        "reason": "mistaken_delete",
    }
    return OperatorDecision(**{**fields, **overrides})


def test_each_decision_shape_saves(vault):
    OperatorDecision(kind="drain_inbox_dlq", requested_by="ops-person").save()
    decision().save()
    decision(delete_action_id=None, delete_command_id=COMMAND_ID).save()
    decision(kind="release_held_delete", reason="reviewed").save()


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"delete_action_id": None}, "operator_decision_kind_shape"),
        ({"delete_command_id": COMMAND_ID}, "operator_decision_kind_shape"),
        ({"reason": None}, "operator_decision_kind_shape"),
        ({"kind": "drain_inbox_dlq"}, "operator_decision_kind_shape"),
        (
            {"kind": "release_held_delete", "delete_action_id": None, "delete_command_id": COMMAND_ID},
            "operator_decision_kind_shape",
        ),
        ({"reason": "because"}, "operator_decision_choices_known"),
        ({"kind": "purge_now"}, "operator_decision_choices_known"),
        ({"delete_action_id": "uk-1-x"}, "operator_decision_formats"),
    ],
)
def test_a_decision_is_refused_out_of_shape(vault, overrides, constraint):
    assert_refused(decision(**overrides), constraint)


def test_a_decision_runs_outcome_is_known(vault):
    made = decision()
    made.save()
    assert_refused(
        DecisionRun(decision=made, claimed_at=timezone.now(), outcome="maybe"), "decision_run_outcome_known"
    )
    DecisionRun(decision=made, claimed_at=timezone.now(), outcome=DecisionRun.Outcome.UNDONE).save()


@pytest.mark.parametrize("kind", [LogEvent.Kind.DECISION, LogEvent.Kind.RELEASE, LogEvent.Kind.UNDO])
def test_a_release_or_undo_names_its_decision(vault, kind):
    event = LogEvent(vault=vault, kind=kind, actor_kind="operator", actor_ref="ops-person", vault_key=VAULT_KEY)
    assert_refused(event, "log_event_kind_shape")
    event.decision_id = uuid.uuid4()
    event.save()

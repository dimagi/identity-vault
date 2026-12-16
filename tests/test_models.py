"""The data model's invariants. Each refusal is checked against the constraint or trigger that made it,
so a test can't pass because some other rule happened to fire."""

import datetime
import uuid

import pytest
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.utils import timezone

from identity_vault.core.models import AppendOnlyViolation, Entry, KeyRecord, LogEvent, Vault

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
    return Entry(**{"vault": vault, "vault_key": VAULT_KEY, "status": Entry.Status.PRE_TOMBSTONE, **overrides})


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


def test_a_withdrawn_entry_needs_its_purge_time(vault):
    assert_refused(withdrawn(vault, purge_after=None), "entry_withdrawn_shape")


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

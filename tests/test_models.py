"""The data model's invariants, enforced by the database itself."""

import pytest
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.utils import timezone

from identity_vault.core.models import Entry, LogEvent, Vault

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_" + "c" * 26
UAID = "k3f9q2abcd"
VAULT_KEY = f"uk-1-{UAID}-0f8fad5b-d9cb-469f-a165-70867728950e"
ENROL_ID = f"uk-1-{UAID}-7c9e6679-7425-40de-944b-e07fc1f90ae7"


@pytest.fixture
def vault():
    return Vault.objects.create(vault_id=VAULT_ID)


def active_entry(vault, **overrides) -> Entry:
    fields = {
        "vault": vault,
        "vault_key": VAULT_KEY,
        "status": Entry.Status.ACTIVE,
        "case_id": "case-1",
        "consent_ref": "palm-consent-v1",
        "enrolled_by_uaid": UAID,
        "enrol_action_id": ENROL_ID,
        "model_sha256": "a" * 64,
        "hand": Entry.Hand.LEFT,
        "strategy": "palm.enrol.v1",
        "wrapped_data_key": b"w",
        "nonce": b"n",
        "ciphertext": b"c",
    }
    fields.update(overrides)
    return Entry(**fields)


def assert_refused(entry: Entry) -> None:
    with pytest.raises(IntegrityError), transaction.atomic():
        entry.save()


def test_a_removed_vault_needs_its_removal_time(vault):
    vault.state = Vault.State.REMOVED
    with pytest.raises(IntegrityError), transaction.atomic():
        vault.save()
    vault.removed_at = timezone.now()
    vault.save()


def test_an_active_entry_saves(vault):
    active_entry(vault).save()


def test_one_entry_per_vault_key(vault):
    active_entry(vault).save()
    assert_refused(active_entry(vault))


@pytest.mark.parametrize("missing", ["case_id", "consent_ref", "model_sha256", "hand", "strategy", "enrolled_by_uaid"])
def test_an_active_entry_needs_its_enrolment(vault, missing):
    assert_refused(active_entry(vault, **{missing: None}))


def test_key_material_is_all_present_or_all_gone(vault):
    assert_refused(active_entry(vault, nonce=None))
    assert_refused(Entry(vault=vault, vault_key=VAULT_KEY, status=Entry.Status.PRE_TOMBSTONE, wrapped_data_key=b"w"))


def test_a_pre_tombstone_has_no_keys_and_may_have_no_case(vault):
    Entry(vault=vault, vault_key=VAULT_KEY, status=Entry.Status.PRE_TOMBSTONE).save()


def test_a_withdrawn_entry_has_a_purge_time_and_a_purged_one_no_keys(vault):
    now = timezone.now()
    assert_refused(active_entry(vault, status=Entry.Status.WITHDRAWN))
    assert_refused(
        active_entry(vault, status=Entry.Status.WITHDRAWN, withdrawn_at=now, purge_after=now, purged_at=now)
    )
    active_entry(
        vault,
        status=Entry.Status.WITHDRAWN,
        withdrawn_at=now,
        purge_after=now,
        purged_at=now,
        wrapped_data_key=None,
        nonce=None,
        ciphertext=None,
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


def test_the_log_refuses_changes_through_django(log_event):
    log_event.kind = LogEvent.Kind.WITHDRAW
    with pytest.raises(TypeError):
        log_event.save()
    with pytest.raises(TypeError):
        log_event.delete()
    with pytest.raises(TypeError):
        LogEvent.objects.all().delete()
    with pytest.raises(TypeError):
        LogEvent.objects.update(kind=LogEvent.Kind.UNDO)


def test_the_log_refuses_changes_in_the_database(log_event):
    for sql in (
        "UPDATE core_logevent SET kind = 'undo' WHERE id = %s",
        "UPDATE core_logevent SET case_id = NULL WHERE id = %s",
        "DELETE FROM core_logevent WHERE id = %s",
    ):
        with pytest.raises(DatabaseError), transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(sql, [log_event.pk])
    assert LogEvent.objects.get(pk=log_event.pk).kind == LogEvent.Kind.PRE_TOMBSTONE


def test_shipped_at_is_set_once(log_event):
    assert LogEvent.objects.filter(pk=log_event.pk).update(shipped_at=timezone.now()) == 1
    with pytest.raises(DatabaseError), transaction.atomic():
        LogEvent.objects.filter(pk=log_event.pk).update(shipped_at=timezone.now())

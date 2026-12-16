"""Creating a vault's keys once per vault (V1b's done-check; D47), and the key records' invariants."""

import hashlib
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.utils import timezone
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import KeyRecord, Vault
from identity_vault.core.vault_keys import KeyRecordMismatch, VaultNotActive, create_vault_keys, current_key
from identity_vault.keys import InvalidKeyInput, KeyKind
from identity_vault.keys.kms import KmsKeyProvider, alias_name
from identity_vault.keys.local import LocalKeyProvider
from tests.support import ROLES

VAULT_ID = "vlt_" + "d" * 26
OTHER_VAULT_ID = "vlt_" + "e" * 26


@pytest.fixture
def local(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


@pytest.fixture
def kms():
    with mock_aws():
        yield aws.client("kms")


@pytest.mark.django_db
def test_the_first_call_creates_the_vault_and_both_keys(local):
    key = create_vault_keys(VAULT_ID, local)
    assert key.kid == f"{VAULT_ID}:t1"
    public = serialization.load_der_public_key(key.public_key)
    assert public.key_size == 3072
    assert Vault.objects.get(vault_id=VAULT_ID).state == Vault.State.ACTIVE
    records = {r.kid: r for r in KeyRecord.objects.filter(vault_id=VAULT_ID)}
    assert set(records) == {f"{VAULT_ID}:t1", f"{VAULT_ID}:r1"}
    assert bytes(records[f"{VAULT_ID}:t1"].public_key) == key.public_key
    assert records[f"{VAULT_ID}:r1"].public_key is None
    assert current_key(VAULT_ID, KeyRecord.Kind.AT_REST).kid == f"{VAULT_ID}:r1"


@pytest.mark.django_db
def test_running_it_twice_leaves_one_set_of_keys(local, tmp_path, captured_logs):
    first = create_vault_keys(VAULT_ID, local)
    files = {p.name: p.read_bytes() for p in (tmp_path / "keys").iterdir()}
    assert create_vault_keys(VAULT_ID, local) == first
    assert KeyRecord.objects.filter(vault_id=VAULT_ID).count() == 2
    assert {p.name: p.read_bytes() for p in (tmp_path / "keys").iterdir()} == files
    events = [(r["event"], r["kid"], r["public_key_sha256"]) for r in captured_logs.records if "kid" in r]
    assert events == [
        ("vault_keys.created", first.kid, first.sha256),
        ("vault_keys.existing", first.kid, first.sha256),
    ]


@pytest.mark.django_db
def test_with_kms_twice_creates_two_kms_keys_in_all(kms):
    provider = KmsKeyProvider(ROLES, client=kms)
    first = create_vault_keys(VAULT_ID, provider)
    assert create_vault_keys(VAULT_ID, KmsKeyProvider(ROLES, client=kms)) == first
    assert len(kms.list_keys()["Keys"]) == 2
    for record in KeyRecord.objects.filter(vault_id=VAULT_ID):
        assert record.key_reference == kms.describe_key(KeyId=alias_name(record.kid))["KeyMetadata"]["Arn"]
    create_vault_keys(OTHER_VAULT_ID, provider)
    assert len(kms.list_keys()["Keys"]) == 4


def test_two_processes_racing_for_one_vault_create_one_set(committing_db, kms):
    created = []
    kms.meta.events.register("provide-client-params.kms.CreateKey", lambda params, **_: created.append(1))
    start = threading.Barrier(2)
    results, errors = [], []

    def worker():
        try:
            start.wait()
            results.append(create_vault_keys(VAULT_ID, KmsKeyProvider(ROLES, client=kms)))
        except Exception as error:  # noqa: BLE001 - reported by the assertion below
            errors.append(error)
        finally:
            connection.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert results[0] == results[1]
    assert len(created) == 2
    assert KeyRecord.objects.filter(vault_id=VAULT_ID).count() == 2


def test_the_log_refuses_truncate_again_after_a_committing_test(committing_db):
    # pytest-django runs committing tests after all the others, in file order, so this one starts
    # after the race test above has been flushed: the trigger must be back on.
    with connection.cursor() as cursor:
        cursor.execute("SELECT tgenabled FROM pg_trigger WHERE tgname = 'core_logevent_no_truncate'")
        assert cursor.fetchone() == ("O",)


@pytest.mark.django_db
def test_a_repeat_refuses_a_public_key_that_differs_from_the_one_published(local):
    key = create_vault_keys(VAULT_ID, local)
    KeyRecord.objects.filter(kid=key.kid).update(public_key=b"\x30" + key.public_key[1:-1] + b"\x00")
    with pytest.raises(KeyRecordMismatch):
        create_vault_keys(VAULT_ID, local)


@pytest.mark.django_db
def test_a_repeat_refuses_an_alias_that_now_names_another_key(kms):
    provider = KmsKeyProvider(ROLES, client=kms)
    create_vault_keys(VAULT_ID, provider)
    recorded = f"{VAULT_ID}:r1"
    KeyRecord.objects.filter(kid=recorded).update(key_reference="arn:aws:kms:eu-west-1:111122223333:key/other")
    with pytest.raises(KeyRecordMismatch):
        create_vault_keys(VAULT_ID, KmsKeyProvider(ROLES, client=kms))


@pytest.mark.django_db
def test_a_repeat_refuses_incomplete_records(local):
    create_vault_keys(VAULT_ID, local)
    KeyRecord.objects.filter(kid=f"{VAULT_ID}:r1").update(retired_at=timezone.now())
    with pytest.raises(KeyRecordMismatch):
        create_vault_keys(VAULT_ID, local)


def test_the_record_kinds_are_the_key_kinds():
    assert set(KeyRecord.Kind.values) == {kind.value for kind in KeyKind}


@pytest.mark.django_db
def test_a_removed_vault_gets_no_keys(local):
    Vault.objects.create(vault_id=VAULT_ID, state=Vault.State.REMOVED, removed_at=timezone.now())
    with pytest.raises(VaultNotActive):
        create_vault_keys(VAULT_ID, local)
    assert not KeyRecord.objects.exists()


@pytest.mark.django_db
def test_a_malformed_vault_id_is_refused_before_anything_is_written(local):
    with pytest.raises(InvalidKeyInput):
        create_vault_keys("vlt_nope", local)
    assert not Vault.objects.exists()


@pytest.mark.django_db
def test_the_command_creates_the_keys_and_logs_the_fingerprint(settings, tmp_path, captured_logs):
    settings.VAULT = settings.VAULT.__class__(**{**vars(settings.VAULT), "local_key_dir": tmp_path / "keys"})
    call_command("vault_create_keys", VAULT_ID)
    (created,) = [r for r in captured_logs.records if r["event"] == "vault_keys.created"]
    public_key = LocalKeyProvider(tmp_path / "keys").transport_public_key(f"{VAULT_ID}:t1")
    assert created["public_key_sha256"] == hashlib.sha256(public_key).hexdigest()
    assert created["vault_id"] == VAULT_ID


@pytest.mark.django_db
def test_the_command_refuses_a_malformed_vault_id_without_echoing_it(captured_logs):
    with pytest.raises(CommandError) as raised:
        call_command("vault_create_keys", "vlt_not-a-vault-id")
    assert raised.value.returncode == 2
    assert [(r["event"], r.get("problem")) for r in captured_logs.records] == [("vault_keys.refused", "invalid")]
    captured_logs.assert_clean("vlt_not-a-vault-id")


# The records' invariants, each checked against the constraint that refuses it.


@pytest.fixture
def vault(db):
    return Vault.objects.create(vault_id=VAULT_ID)


def record(vault, kid: str, kind: str, number: int, public_key: bytes | None = b"spki") -> KeyRecord:
    return KeyRecord(vault=vault, kid=kid, kind=kind, number=number, public_key=public_key)


def assert_refused(row: KeyRecord, constraint: str) -> None:
    with pytest.raises(IntegrityError) as raised, transaction.atomic():
        row.save()
    assert raised.value.__cause__.diag.constraint_name == constraint


@pytest.mark.parametrize("kid", [f"{VAULT_ID}:t0", f"{VAULT_ID}:x1", f"{VAULT_ID}:t1\n", "t1"])
def test_a_key_id_must_have_its_format(vault, kid):
    assert_refused(record(vault, kid, "t", 1), "key_record_kid_format")


@pytest.mark.parametrize(
    ("kid", "kind", "number"),
    [
        (f"{OTHER_VAULT_ID}:t1", "t", 1),  # another vault's key ID
        (f"{VAULT_ID}:t2", "t", 1),
        (f"{VAULT_ID}:r1", "t", 1),
    ],
)
def test_a_key_id_must_name_its_own_vault_kind_and_number(vault, kid, kind, number):
    Vault.objects.create(vault_id=OTHER_VAULT_ID)
    assert_refused(record(vault, kid, kind, number), "key_record_kid_parts")


def test_only_a_transport_key_has_a_public_key(vault):
    assert_refused(record(vault, f"{VAULT_ID}:t1", "t", 1, None), "key_record_public_key_iff_transport")
    assert_refused(record(vault, f"{VAULT_ID}:r1", "r", 1, b"spki"), "key_record_public_key_iff_transport")


def test_a_vault_has_one_current_key_of_each_kind(vault):
    record(vault, f"{VAULT_ID}:t1", "t", 1).save()
    assert_refused(record(vault, f"{VAULT_ID}:t2", "t", 2), "key_record_one_current_per_kind")
    KeyRecord.objects.filter(kid=f"{VAULT_ID}:t1").update(retired_at=timezone.now())
    record(vault, f"{VAULT_ID}:t2", "t", 2).save()
    assert current_key(VAULT_ID, KeyRecord.Kind.TRANSPORT).kid == f"{VAULT_ID}:t2"

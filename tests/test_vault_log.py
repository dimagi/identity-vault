"""Copying the vault log to its bucket (`vault_log`, `worker.shipping`; 04 V1d, D53)."""

import json
import threading
import uuid

import pytest
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import LogEvent, Vault
from identity_vault.vault_log import FIELDS, LogBucket, object_key
from identity_vault.worker import shipping
from tests.builders import create_log_bucket

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_" + "c" * 26
UAID = "k3f9q2abcd"
VAULT_KEY = f"uk-1-{UAID}-0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.fixture
def s3(settings):
    with mock_aws():
        yield create_log_bucket(settings)


def event(**overrides) -> LogEvent:
    fields = {
        "vault": Vault.objects.get_or_create(vault_id=VAULT_ID)[0],
        "kind": LogEvent.Kind.WITHDRAW,
        "actor_kind": LogEvent.ActorKind.UAID,
        "actor_ref": UAID,
        "action_type": "delete",
        "vault_key": VAULT_KEY,
        "case_id": "case-1",
        "reason": "consent_withdrawn",
    }
    return LogEvent.objects.create(**{**fields, **overrides})


def stored(s3, settings, made: LogEvent) -> dict:
    made.refresh_from_db()
    found = s3.get_object(Bucket=settings.VAULT.log_bucket, Key=object_key(made))
    return json.loads(found["Body"].read())


def test_each_event_is_one_object_with_exactly_its_fields(s3, settings):
    made = event()
    assert shipping.ship() == 1
    document = stored(s3, settings, made)
    assert set(document) == {"ver", "seq", "vault_id", *FIELDS}
    assert document["ver"] == 1
    assert document["seq"] == made.pk
    assert document["vault_id"] == VAULT_ID
    assert document["event_id"] == str(made.event_id)
    assert (document["kind"], document["vault_key"], document["reason"]) == (
        "withdraw",
        VAULT_KEY,
        "consent_withdrawn",
    )
    assert document["command_id"] is None
    day = made.occurred_at.strftime("%Y/%m/%d")
    assert object_key(made) == f"v1/{day}/{made.event_id}.json"


def test_a_copied_event_is_marked_and_not_copied_again(s3, settings):
    made = event()
    shipping.ship()
    made.refresh_from_db()
    assert made.shipped_at is not None
    assert shipping.ship() == 0


def test_copying_again_writes_the_same_bytes(s3, settings):
    made = event(decision_id=uuid.uuid4(), kind=LogEvent.Kind.UNDO, actor_kind="operator", actor_ref="ops-person")
    made.refresh_from_db()
    bucket = LogBucket()
    bucket.put(made)
    first = s3.get_object(Bucket=settings.VAULT.log_bucket, Key=object_key(made))["Body"].read()
    bucket.put(made)
    second = s3.get_object(Bucket=settings.VAULT.log_bucket, Key=object_key(made))["Body"].read()
    assert first == second
    assert json.loads(first)["decision_id"] == str(made.decision_id)


def test_events_are_copied_oldest_first(s3, settings):
    made = [event(), event(kind=LogEvent.Kind.PURGE, actor_kind="system", actor_ref="system")]
    copied = []

    class Recording(LogBucket):
        def put(self, e):
            copied.append(e.pk)
            super().put(e)

    shipping.ship(Recording())
    assert copied == [m.pk for m in made]


def test_a_bucket_that_cant_be_reached_leaves_the_rest_for_the_next_pass(settings, captured_logs):
    with mock_aws():
        made = event()
        assert shipping.ship() == 0  # no bucket yet
        made.refresh_from_db()
        assert made.shipped_at is None
        failed = [r for r in captured_logs.records if r["event"] == "log.ship_failed"]
        assert [r["error_code"] for r in failed] == ["NoSuchBucket"]
        captured_logs.assert_clean(settings.VAULT.log_bucket)
        create_log_bucket(settings)
        assert shipping.ship() == 1


def test_a_stopping_worker_copies_nothing_more(s3):
    event()
    stopping = threading.Event()
    stopping.set()
    assert shipping.ship(stopping=stopping) == 0


def test_each_pass_copies_at_most_its_limit(s3, monkeypatch):
    monkeypatch.setattr(shipping, "SHIP_LIMIT", 2)
    for _ in range(3):
        event()
    assert shipping.ship() == 2
    assert shipping.ship() == 1


def test_the_log_bucket_uses_the_configured_name(s3, settings):
    event()
    shipping.ship()
    listed = aws.client("s3").list_objects_v2(Bucket=settings.VAULT.log_bucket)
    assert listed["KeyCount"] == 1


def test_the_copy_carries_every_column_a_restore_needs():
    """A column added to the vault log but not to the copy would be lost to a restore for good."""
    columns = {f.name for f in LogEvent._meta.concrete_fields} - {"id", "vault", "shipped_at"}
    assert set(FIELDS) == columns


def test_the_time_is_written_to_the_microsecond_in_utc(s3, settings):
    made = event()
    shipping.ship()
    made.refresh_from_db()
    written = stored(s3, settings, made)["occurred_at"]
    assert written == made.occurred_at.isoformat(timespec="microseconds")
    assert written.endswith("+00:00")

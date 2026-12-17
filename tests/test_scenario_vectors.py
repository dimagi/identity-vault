"""identity-protocols' scenario vectors, the vault's party, run through the real worker (04 V1c).

The runner follows the vectors README's rules:
- it runs a vector unless its `requires` names a unit that hasn't landed;
- it fails, never skips, on a step event, an expectation key or a step expectation's key it doesn't
  know;
- every message the vault emits must pass PersonalID's own outbox check, whether or not an
  expectation names it.

Each `deliver` step puts its message on the (moto) inbox, and each step runs one worker pass with
the clock at the step's time. A `tick` is a pass with nothing new on the inbox, which runs the
expiries. The step's expectation is matched against what reached the outbox, using the vectors'
own matcher. Then the vault's entries, pending actions and flagged items are compared.
"""

import json

import identity_protocols_vectors as vectors
import pytest
from django.conf import settings
from identity_protocols import messages
from identity_protocols_vectors import matching
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import Entry, FlagNotice, InboxAction, LogEvent
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.outbox import Outbox
from identity_vault.worker.context import Context
from identity_vault.worker.intake import InboxQueue
from identity_vault.worker.loop import Worker
from identity_vault.worker.results import FLAGGED_CODES
from tests.builders import at, body, create_log_bucket, seed_vault

pytestmark = pytest.mark.django_db

LANDED = {"V1b", "V1c"}
EVENTS = {"deliver", "tick", "submit"}  # `submit` is PersonalID's, so the vault skips it
EXPECT_KEYS = {"steps", "entries", "pending", "flagged"}
ENTRY_STATES = {"active": "active", "withdrawn": "tombstoned", "pre_tombstone": "pre_tombstoned"}

VAULT_VECTORS = vectors.select(kind="scenario", party="vault")
RUNNABLE = [v for v in VAULT_VECTORS if set(v["requires"]["vault"]) <= LANDED]


def test_the_vectors_this_unit_runs():
    """19 of the vault's 40; the rest need V1d (deletes of existing entries) or V2 (models)."""
    assert len(VAULT_VECTORS) == 40
    assert len(RUNNABLE) == 19
    later = {unit for v in VAULT_VECTORS for unit in v["requires"]["vault"]} - LANDED
    assert later == {"V1d", "V2"}


def test_the_matchers_the_vectors_assume_are_the_vaults():
    from identity_vault.matching import default_registry

    for vector in RUNNABLE:
        assert vector["inputs"]["vault"]["matchers"] == default_registry().declared()


class Runner:
    def __init__(self, vector: dict, provider, sqs):
        self.vector = vector
        self.sqs = sqs
        self.inbox = sqs.get_queue_url(QueueName=settings.VAULT.inbox_queue)["QueueUrl"]
        self.outbox = sqs.get_queue_url(QueueName=settings.VAULT.outbox_queue)["QueueUrl"]
        self.provider = provider
        self.now = at(vector["clock"])

    def step(self, event: dict) -> list[dict]:
        unknown = set(event) - EVENTS - {"at"}
        assert not unknown, unknown
        self.now = at(event["at"])
        if "deliver" in event:
            self.sqs.send_message(QueueUrl=self.inbox, MessageBody=body(event["deliver"]))
        return self.run_pass()

    def run_pass(self) -> list[dict]:
        ctx = Context(provider=self.provider, outbox=Outbox(self.sqs), clock=lambda: self.now)
        worker = Worker(ctx, inbox=InboxQueue(self.sqs), dlq=InboxQueue(self.sqs, dead_letter=True))
        worker.run_once()
        emitted = []
        while batch := self.sqs.receive_message(QueueUrl=self.outbox, MaxNumberOfMessages=10).get("Messages", []):
            for message in batch:
                emitted.append(json.loads(message["Body"]))
                self.sqs.delete_message(QueueUrl=self.outbox, ReceiptHandle=message["ReceiptHandle"])
        for message in emitted:
            messages.check_message("outbox", message)
        return emitted


@pytest.fixture
def sqs(settings):
    with mock_aws():
        client = aws.client("sqs")
        for queue in (settings.VAULT.inbox_queue, settings.VAULT.inbox_dlq_queue, settings.VAULT.outbox_queue):
            client.create_queue(QueueName=queue)
        create_log_bucket(settings)
        yield client


def entries() -> dict:
    return {e.vault_key: ENTRY_STATES[e.status] for e in Entry.objects.all()}


def pending() -> list[str]:
    return [row.action_id for row in InboxAction.objects.exclude(state="final")]


def flagged() -> list[dict]:
    actions = [
        {"action_id": row.action_id, "code": row.code}
        for row in InboxAction.objects.filter(state="final", code__in=FLAGGED_CODES)
    ]
    notices = [{"action_id": n.action_id, "code": n.code, "flag_id": str(n.flag_id)} for n in FlagNotice.objects.all()]
    return actions + notices


@pytest.mark.parametrize("vector", RUNNABLE, ids=[v["id"] for v in RUNNABLE])
def test_vault_scenario(vector, sqs, tmp_path):
    expected = vector["expect"]["vault"]
    assert set(expected) == EXPECT_KEYS
    provider = LocalKeyProvider(tmp_path / "keys")
    seed_vault(vector, provider)
    runner = Runner(vector, provider, sqs)
    by_step = {s["step"]: s for s in expected["steps"]}
    for index, event in enumerate(vector["steps"]):
        if "submit" in event and "deliver" not in event:
            continue
        emitted = runner.step(event)
        step = by_step.pop(index)
        assert set(step) <= {"step", "outbox", "ordered"}, set(step)  # a key this runner doesn't know
        problems = matching.check_step(step["outbox"], emitted, ordered=step.get("ordered", False))
        assert problems == [], (index, problems, emitted)
    assert by_step == {}, "an expected step was never run"
    assert entries() == expected["entries"]
    assert matching.same_items(expected["pending"], pending()), pending()
    assert matching.same_items(expected["flagged"], flagged()), flagged()

    # Invariants: no final action keeps its envelope, and each has its vault-log entry.
    assert not InboxAction.objects.filter(state="final", envelope__isnull=False).exists()
    logged = set(LogEvent.objects.filter(kind="action").values_list("envelope_sha256", flat=True))
    assert set(InboxAction.objects.filter(state="final").values_list("envelope_sha256", flat=True)) <= logged

    # Every message delivered again changes nothing and emits nothing (D47).
    state = (entries(), sorted(pending()), InboxAction.objects.filter(state="final").count())
    for event in vector["steps"]:
        if "deliver" in event:
            sqs.send_message(QueueUrl=runner.inbox, MessageBody=body(event["deliver"]))
    assert runner.run_pass() == []
    assert (entries(), sorted(pending()), InboxAction.objects.filter(state="final").count()) == state

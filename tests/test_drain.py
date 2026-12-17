"""Draining the inbox's dead-letter queue only when an operator asks, through the normal intake
(08 §5.3; 04 V1c)."""

import dataclasses
import threading

import pytest
from botocore.exceptions import ClientError
from django.core.management import call_command
from django.core.management.base import CommandError
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import DecisionRun, InboxAction, LogEvent, OperatorDecision
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.outbox import Outbox
from identity_vault.worker import drain, intake
from identity_vault.worker.context import Context
from identity_vault.worker.intake import InboxQueue
from identity_vault.worker.loop import Worker
from tests.builders import at, body, create_log_bucket, scenario, seed_vault

pytestmark = pytest.mark.django_db


@pytest.fixture
def setup(settings, tmp_path, monkeypatch):
    monkeypatch.setattr(drain, "WAIT_SECONDS", 0)  # moto's empty receive needn't wait
    with mock_aws():
        sqs = aws.client("sqs")
        for queue in (settings.VAULT.inbox_queue, settings.VAULT.inbox_dlq_queue, settings.VAULT.outbox_queue):
            sqs.create_queue(QueueName=queue)
        create_log_bucket(settings)
        dlq = sqs.get_queue_url(QueueName=settings.VAULT.inbox_dlq_queue)["QueueUrl"]
        vector = scenario("results-left-entry-left-samples")
        provider = LocalKeyProvider(tmp_path / "keys")
        seed_vault(vector, provider)
        ctx = Context(provider=provider, outbox=Outbox(sqs), clock=lambda: at(vector["steps"][0]["at"]))
        worker = Worker(ctx, inbox=InboxQueue(sqs), dlq=InboxQueue(sqs, dead_letter=True))
        yield sqs, dlq, vector, worker


def waiting(sqs, url) -> int:
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    return sum(int(v) for v in sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"].values())


def test_the_dead_letter_queue_is_read_only_after_an_operator_decision(setup):
    sqs, dlq, vector, worker = setup
    sqs.send_message(QueueUrl=dlq, MessageBody=body(vector["steps"][0]["deliver"]))
    worker.run_once()
    assert not InboxAction.objects.exists()
    assert waiting(sqs, dlq) == 1


def test_a_drain_takes_messages_in_through_the_normal_path_and_leaves_what_it_cant(setup):
    sqs, dlq, vector, worker = setup
    sqs.send_message(QueueUrl=dlq, MessageBody=body(vector["steps"][0]["deliver"]))
    sqs.send_message(QueueUrl=dlq, MessageBody="not json")
    decision = OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    worker.run_once()
    run = DecisionRun.objects.get(decision=decision)
    assert (run.taken, run.left, run.finished_at is not None) == (1, 1, True)
    assert InboxAction.objects.get().state == "final"  # processed in the same pass
    assert waiting(sqs, dlq) == 1


def test_a_drain_decision_is_carried_out_once(setup):
    sqs, dlq, vector, worker = setup
    OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    worker.run_once()
    sqs.send_message(QueueUrl=dlq, MessageBody=body(vector["steps"][0]["deliver"]))
    worker.run_once()
    assert DecisionRun.objects.count() == 1
    assert not InboxAction.objects.exists()


def test_the_operator_command_records_the_decision_and_who_asked(setup):
    call_command("vault_request_drain")
    decision = OperatorDecision.objects.get()
    assert (decision.kind, decision.requested_by) == ("drain_inbox_dlq", "local")
    event = LogEvent.objects.get(kind="drain")
    assert (event.actor_kind, event.actor_ref) == ("operator", "local")


def test_outside_local_the_operator_command_must_run_as_an_assumed_role(setup, settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging")
    with pytest.raises(CommandError):
        call_command("vault_request_drain")
    assert not OperatorDecision.objects.exists()


class FailingReceive(InboxQueue):
    def receive(self, wait_seconds):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "secret"}}, "ReceiveMessage")


def test_a_drain_cut_short_records_nothing_and_is_carried_out_next_pass(setup):
    sqs, dlq, vector, worker = setup
    decision = OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    assert drain.run_requested(worker.ctx, FailingReceive(sqs, dead_letter=True)) == 0
    assert not DecisionRun.objects.exists()
    stopping = threading.Event()
    stopping.set()
    assert drain.run_requested(worker.ctx, worker.dlq, stopping) == 0
    assert not DecisionRun.objects.exists()
    sqs.send_message(QueueUrl=dlq, MessageBody=body(vector["steps"][0]["deliver"]))
    worker.run_once()
    assert DecisionRun.objects.get(decision=decision).taken == 1


def test_a_drain_waits_for_the_queue_to_come_back_empty_twice(setup, monkeypatch):
    """A short receive can come back empty from a queue that isn't (SQS documents it)."""
    sqs, dlq, vector, worker = setup
    OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    message = vector["steps"][0]["deliver"]
    replies = iter([intake.Received(0, 0), "deliver", intake.Received(0, 0), intake.Received(0, 0)])
    real = intake.receive

    def receive(queue, wait_seconds):
        reply = next(replies)
        if reply == "deliver":
            sqs.send_message(QueueUrl=dlq, MessageBody=body(message))
            return real(queue, wait_seconds=0)
        return reply

    monkeypatch.setattr(intake, "receive", receive)
    assert drain.run_requested(worker.ctx, worker.dlq) == 1

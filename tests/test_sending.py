"""Outbox messages go out only after the change they report commits, and are never lost to a failed
send (04 V1c, from V1b's review)."""

import json
import threading
import uuid
from datetime import UTC, datetime

import pytest
from django.db import transaction
from identity_protocols import messages
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import OutgoingMessage
from identity_vault.outbox import InvalidMessage, Outbox, action_result, command_result
from identity_vault.worker import sending

pytestmark = pytest.mark.django_db

ACTION_ID = "uk-1-k3f9q2abcd-0f8fad5b-d9cb-469f-a165-70867728950e"
WHEN = datetime(2027, 1, 15, 9, 12, 3, 120000, tzinfo=UTC)


@pytest.fixture
def sqs(settings):
    with mock_aws():
        client = aws.client("sqs")
        client.create_queue(QueueName=settings.VAULT.outbox_queue)
        yield client


def received(sqs, settings) -> list[dict]:
    url = sqs.get_queue_url(QueueName=settings.VAULT.outbox_queue)["QueueUrl"]
    found = []
    while batch := sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10).get("Messages", []):
        found += [json.loads(m["Body"]) for m in batch]
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return found


def a_result(code: str = "RECORD_INVALID") -> dict:
    """A rejection as 05 §6 shapes it."""
    return {
        "ver": 1,
        "action_id": ACTION_ID,
        "type": "enroll",
        "vault_key": None,
        "status": "rejected",
        "code": code,
        "processed_at": "2027-01-15T09:12:03.120Z",
    }


def a_command_result() -> dict:
    return command_result(str(uuid.uuid4()), "register_application", "ok", None, WHEN, {})


class RolledBack(Exception):
    pass


def test_a_rolled_back_change_leaves_nothing_to_send(sqs, settings):
    with pytest.raises(RolledBack), transaction.atomic():
        sending.queue(a_command_result())
        raise RolledBack()
    assert not OutgoingMessage.objects.exists()
    assert sending.flush(Outbox(sqs)) == 0
    assert received(sqs, settings) == []


def test_queueing_sends_nothing_until_the_flush(sqs, settings):
    """The loop flushes after a pass's work has committed (`worker.loop`)."""
    sending.queue(a_command_result())
    assert received(sqs, settings) == []
    assert sending.flush(Outbox(sqs)) == 1
    (message,) = received(sqs, settings)
    assert message["type"] == "command_result"
    assert not OutgoingMessage.objects.exists()


def test_messages_go_out_in_the_order_they_were_written(sqs, settings):
    first, second = a_command_result(), a_command_result()
    sending.queue(first)
    sending.queue(second)
    assert sending.flush(Outbox(sqs)) == 2
    assert [m["command_id"] for m in received(sqs, settings)] == [first["command_id"], second["command_id"]]


def test_an_unreachable_outbox_leaves_the_message_for_the_next_flush(sqs, settings, captured_logs):
    sending.queue(a_command_result())
    assert sending.flush(Outbox(sqs, queue_name="no-such-queue")) == 0
    assert OutgoingMessage.objects.count() == 1
    assert [r["event"] for r in captured_logs.records][-2:] == ["outbox.send_failed", "outbox.waiting"]
    assert sending.flush(Outbox(sqs)) == 1
    assert len(received(sqs, settings)) == 1


def test_a_flush_is_bounded_and_stops_when_the_worker_does(sqs, settings, monkeypatch):
    monkeypatch.setattr(sending, "FLUSH_LIMIT", 2)
    for _ in range(3):
        sending.queue(a_command_result())
    assert sending.flush(Outbox(sqs)) == 2
    stopping = threading.Event()
    stopping.set()
    assert sending.flush(Outbox(sqs), stopping=stopping) == 0
    assert OutgoingMessage.objects.count() == 1


def test_an_action_result_is_what_personalid_accepts():
    message = action_result(ACTION_ID, a_result())
    messages.check_message("outbox", message)
    assert message == {"ver": 1, "type": "action_result", "action_id": ACTION_ID, "result": a_result()}


def test_a_command_result_is_what_personalid_accepts():
    command_id = str(uuid.uuid4())
    message = command_result(command_id, "create_vault", "rejected", "RATE_LIMITED", WHEN, None)
    messages.check_message("outbox", message)
    assert message["processed_at"] == "2027-01-15T09:12:03.120Z"


@pytest.mark.parametrize(
    "build",
    [
        lambda: action_result("not an id", a_result()),
        lambda: action_result(ACTION_ID, a_result(code="lowercase")),
        lambda: command_result(str(uuid.uuid4()), "create_vault", "ok", "RECORD_INVALID", WHEN, {"kid": "x"}),
        lambda: command_result(str(uuid.uuid4()), "create_vault", "rejected", None, WHEN, None),
    ],
)
def test_a_message_personalid_would_refuse_is_never_built(build):
    with pytest.raises(InvalidMessage):
        build()

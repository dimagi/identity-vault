"""The worker's loop: a pass takes the inbox in, processes commands then actions, and sends after the
commit; and a worker killed at any point loses nothing (04 V1c)."""

import json
import threading
from datetime import timedelta

import pytest
from django.db import OperationalError
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import InboxAction, LogEvent, OutgoingMessage
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.outbox import Outbox
from identity_vault.worker import actions, attempts, intake, loop
from identity_vault.worker.context import Context
from identity_vault.worker.intake import InboxQueue
from identity_vault.worker.loop import Worker
from tests.builders import at, body, command, create_log_bucket, scenario, seed_vault

pytestmark = pytest.mark.django_db

VECTOR = "results-left-entry-left-samples"


@pytest.fixture
def queues(settings):
    with mock_aws():
        sqs = aws.client("sqs")
        urls = {
            name: sqs.create_queue(QueueName=queue)["QueueUrl"]
            for name, queue in (
                ("inbox", settings.VAULT.inbox_queue),
                ("dlq", settings.VAULT.inbox_dlq_queue),
                ("outbox", settings.VAULT.outbox_queue),
            )
        }
        create_log_bucket(settings)
        yield sqs, urls


@pytest.fixture
def vault(tmp_path):
    vector = scenario(VECTOR)
    provider = LocalKeyProvider(tmp_path / "keys")
    seed_vault(vector, provider)
    return vector, provider


def worker(queues, provider, when) -> Worker:
    sqs, _ = queues
    ctx = Context(provider=provider, outbox=Outbox(sqs), clock=lambda: when)
    return Worker(ctx, inbox=InboxQueue(sqs), dlq=InboxQueue(sqs, dead_letter=True))


def sent(queues) -> list[dict]:
    sqs, urls = queues
    found = []
    while batch := sqs.receive_message(QueueUrl=urls["outbox"], MaxNumberOfMessages=10).get("Messages", []):
        for m in batch:
            found.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=urls["outbox"], ReceiptHandle=m["ReceiptHandle"])
    return found


def test_a_pass_processes_commands_before_actions_and_sends_the_results(queues, vault):
    """The results are queued in the pass's order, then sent from the pass's flush."""
    sqs, urls = queues
    vector, provider = vault
    enrol = vector["steps"][0]["deliver"]
    application = {"vault_id": enrol and vector["inputs"]["vault"]["vault_id"], "application_id": "app_" + "d" * 26}
    register = command("register_application", {**application, "id_schemes": ["uk-1"]})
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(enrol))
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(register))
    worker(queues, provider, at(vector["steps"][0]["at"])).run_once()
    assert [m["type"] for m in sent(queues)] == ["command_result", "action_result"]
    assert not OutgoingMessage.objects.exists()


def test_a_pass_copies_the_vault_log_to_its_bucket(queues, vault, settings):
    sqs, urls = queues
    vector, provider = vault
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(vector["steps"][0]["deliver"]))
    worker(queues, provider, at(vector["steps"][0]["at"])).run_once()
    assert LogEvent.objects.filter(shipped_at__isnull=True).count() == 0
    listed = aws.client("s3").list_objects_v2(Bucket=settings.VAULT.log_bucket)
    assert listed["KeyCount"] == LogEvent.objects.count() > 0


def test_results_dont_wait_for_the_log_bucket(queues, vault, settings):
    """D53: a bucket that can't be reached holds back the log's copy, not PersonalID's results."""
    sqs, urls = queues
    vector, provider = vault
    s3 = aws.client("s3")
    s3.delete_bucket(Bucket=settings.VAULT.log_bucket)
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(vector["steps"][0]["deliver"]))
    worker(queues, provider, at(vector["steps"][0]["at"])).run_once()
    assert [m["type"] for m in sent(queues)] == ["action_result"]
    assert LogEvent.objects.filter(shipped_at__isnull=True).exists()


def test_a_worker_killed_after_the_inbox_write_loses_nothing(queues, vault, monkeypatch):
    sqs, urls = queues
    vector, provider = vault
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(vector["steps"][0]["deliver"]))
    when = at(vector["steps"][0]["at"])

    def killed(ctx):
        raise SystemExit()

    monkeypatch.setattr(actions, "process_next", killed)
    with pytest.raises(SystemExit):
        worker(queues, provider, when).run_once()
    assert InboxAction.objects.get().state == "received"
    monkeypatch.undo()
    worker(queues, provider, when).run_once()
    (result,) = sent(queues)
    assert result["result"]["status"] == "ok"


def test_a_worker_killed_mid_action_has_it_retried_after_its_lease(queues, vault, monkeypatch):
    sqs, urls = queues
    vector, provider = vault
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(vector["steps"][0]["deliver"]))
    when = at(vector["steps"][0]["at"])

    def killed(pk, ctx):
        raise SystemExit()

    monkeypatch.setattr(actions, "process", killed)
    with pytest.raises(SystemExit):
        worker(queues, provider, when).run_once()
    monkeypatch.undo()
    row = InboxAction.objects.get()
    assert (row.state, row.attempts) == ("received", 1)
    worker(queues, provider, when).run_once()  # leased: not yet
    assert sent(queues) == []
    worker(queues, provider, when + attempts.FIRST_BACKOFF).run_once()
    (result,) = sent(queues)
    assert result["result"]["status"] == "ok"


def test_a_tick_expires_what_has_waited_too_long(queues, tmp_path):
    vector = scenario("ooo-verify-expires")
    provider = LocalKeyProvider(tmp_path / "keys")
    seed_vault(vector, provider)
    sqs, urls = queues
    sqs.send_message(QueueUrl=urls["inbox"], MessageBody=body(vector["steps"][0]["deliver"]))
    worker(queues, provider, at(vector["steps"][0]["at"])).run_once()
    assert sent(queues) == []
    worker(queues, provider, at(vector["steps"][0]["at"]) + timedelta(days=30, minutes=1)).run_once()
    (result,) = sent(queues)
    assert result["result"]["code"] == "ENROLMENT_NOT_RECEIVED"


def test_stop_ends_the_loop_between_units_of_work(queues, vault, monkeypatch, captured_logs):
    monkeypatch.setattr(loop, "LONG_POLL_SECONDS", 0)
    _, provider = vault
    running = worker(queues, provider, at("2027-01-15T09:00:00.000Z"))
    thread = threading.Thread(target=running.run_forever)
    thread.start()
    running.stop()
    thread.join(timeout=10)
    assert not thread.is_alive()
    events = [r["event"] for r in captured_logs.records if r["event"].startswith("worker.")]
    assert events == ["worker.started", "worker.stopped"]


def test_a_pass_that_fails_on_the_database_is_logged_and_the_loop_goes_on(queues, vault, monkeypatch, captured_logs):
    monkeypatch.setattr(loop, "LONG_POLL_SECONDS", 0)
    monkeypatch.setattr(loop, "FIRST_PAUSE_SECONDS", 0)
    _, provider = vault
    running = worker(queues, provider, at("2027-01-15T09:00:00.000Z"))
    passes = []

    def receive(queue, wait_seconds):
        passes.append(1)
        if len(passes) == 1:
            raise OperationalError("the database went away")
        running.stop()
        return intake.Received(0, 0)

    monkeypatch.setattr(loop, "receive", receive)
    closed = []
    # The real one would drop this test's own connection, which holds its transaction.
    monkeypatch.setattr(loop, "close_old_connections", lambda: closed.append(1))
    running.run_forever()
    assert closed == [1]
    assert len(passes) == 2
    (failed,) = [r for r in captured_logs.records if r["event"] == "worker.pass_failed"]
    assert failed["exc_class"].endswith("OperationalError")
    captured_logs.assert_clean("the database went away")


class RecordingEvent(threading.Event):
    """A stop event whose waits return at once, recording how long the loop asked to pause."""

    def __init__(self):
        super().__init__()
        self.pauses = []

    def wait(self, timeout=None):
        self.pauses.append(timeout)
        return self.is_set()


def test_a_receive_sqs_refuses_makes_the_loop_pause_longer_each_time(queues, vault, monkeypatch):
    """Rather than spin: a refused receive is a failed pass."""
    _, provider = vault
    running = worker(queues, provider, at("2027-01-15T09:00:00.000Z"))
    running._stopping = RecordingEvent()
    passes = []

    def refused(queue, wait_seconds):
        passes.append(1)
        if len(passes) == 4:
            running.stop()
        return intake.Received(0, 0, failed=True)

    monkeypatch.setattr(loop, "receive", refused)
    running.run_forever()
    assert running._stopping.pauses[:3] == [1, 2, 4]


def test_any_failure_in_a_pass_is_logged_and_the_loop_goes_on(queues, vault, monkeypatch, captured_logs):
    """Not only a database error: a bug in a pass must not end the worker."""
    monkeypatch.setattr(loop, "FIRST_PAUSE_SECONDS", 0)
    monkeypatch.setattr(loop, "close_old_connections", lambda: None)
    _, provider = vault
    running = worker(queues, provider, at("2027-01-15T09:00:00.000Z"))
    passes = []

    def receive(queue, wait_seconds):
        passes.append(1)
        if len(passes) == 1:
            raise ValueError("SECRET in a message")
        running.stop()
        return intake.Received(0, 0)

    monkeypatch.setattr(loop, "receive", receive)
    running.run_forever()
    assert len(passes) == 2
    (failed,) = [r for r in captured_logs.records if r["event"] == "worker.pass_failed"]
    assert failed["exc_class"] == "builtins.ValueError"
    captured_logs.assert_clean("SECRET")

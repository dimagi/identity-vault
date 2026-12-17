"""Taking inbox messages into the database: each once, by its own ID, before the SQS message goes
(04 V1c; 07 §6.2; D47)."""

import pytest
from botocore.exceptions import ClientError
from django.utils import timezone
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import Entry, FlagNotice, InboxAction, InboxCommand, LogEvent, Vault
from identity_vault.worker import intake
from identity_vault.worker.intake import InboxQueue, Outcome, ingest
from tests.builders import body, command, delivered

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_test0vt0a00000000000000000"
MESSAGE_ID = "6f1c1a5e-2c1f-4c6b-9a0e-3f0b8c6d7e21"


def take(message) -> Outcome:
    return ingest(body(message) if isinstance(message, dict) else message, message_id=MESSAGE_ID)


def test_an_action_is_stored_once_by_its_action_id(captured_logs):
    message = delivered("vault-dedup-by-action-id")
    assert take(message) is Outcome.NEW
    assert take(message) is Outcome.DUPLICATE
    (row,) = InboxAction.objects.all()
    assert (row.action_id, row.envelope, row.intake_code) == (message["action_id"], message["envelope"], None)
    assert row.state == InboxAction.State.RECEIVED
    assert [r["event"] for r in captured_logs.records] == ["inbox.received", "inbox.duplicate"]
    captured_logs.assert_clean(message["envelope"][:40])


@pytest.mark.parametrize(
    ("vector_id", "code"),
    [
        ("vault-inbox-action-id-mismatch", "ACTION_ID_MISMATCH"),
        ("vault-inbox-envelope-sha256-mismatch", "ENVELOPE_SHA256_MISMATCH"),
    ],
)
def test_an_action_that_doesnt_match_its_envelope_is_stored_to_be_answered(vector_id, code):
    assert take(delivered(vector_id)) is Outcome.NEW
    assert InboxAction.objects.get().intake_code == code


def test_a_command_delivered_twice_is_stored_once():
    message = command("register_application", {"vault_id": VAULT_ID})
    assert take(message) is Outcome.NEW
    assert take(message) is Outcome.DUPLICATE
    row = InboxCommand.objects.get()
    assert (str(row.command_id), row.issued_by_kind, row.issued_by_ref) == (
        message["command_id"],
        "personalid_admin",
        "1",
    )


def test_a_command_the_vault_refuses_is_stored_to_be_answered():
    assert take(delivered("vault-unknown-command")) is Outcome.NEW
    assert InboxCommand.objects.get().intake_code == "ARGS_INVALID"


def test_a_flag_notice_is_recorded_once_and_touches_no_entry():
    message = delivered("vault-flag-notice-recorded")
    vault = Vault.objects.create(vault_id=message["vault_id"])
    existing = Entry.objects.create(
        vault=vault, vault_key=message["vault_key"], status="pre_tombstone", deleted_at=timezone.now()
    )
    before = Entry.objects.values().get(pk=existing.pk)
    assert take(message) is Outcome.NEW
    assert take(message) is Outcome.DUPLICATE
    notice = FlagNotice.objects.get()
    assert (str(notice.flag_id), notice.code, notice.action_id) == (
        message["flag_id"],
        "ID_COLLISION",
        message["action_id"],
    )
    assert Entry.objects.values().get(pk=existing.pk) == before
    assert Entry.objects.count() == 1


def test_a_flag_notices_log_entry_names_no_claimed_id():
    """The IDs are PersonalID's claims, which may be someone else's key; the log can't be deleted."""
    message = delivered("vault-flag-notice-recorded")
    take(message)
    (event,) = LogEvent.objects.all()
    assert (event.kind, str(event.flag_id), event.code) == ("flag", message["flag_id"], "ID_COLLISION")
    assert (event.action_id, event.vault_key) == (None, None)
    assert event.envelope_sha256 == message["envelope_sha256"]


def test_a_flag_code_the_vault_doesnt_know_stays_out_of_the_log():
    message = dict(delivered("vault-flag-notice-recorded"), code="SOMEONES_NAME_IN_CAPITALS")
    take(message)
    assert FlagNotice.objects.get().code == "SOMEONES_NAME_IN_CAPITALS"
    assert LogEvent.objects.get().code is None


def test_a_timestamp_the_calendar_doesnt_have_is_left_on_the_queue(captured_logs):
    """30 February passes the schema's pattern; storing it would crash the worker on every receive."""
    message = dict(delivered("vault-dedup-by-action-id"), received_at="2027-02-30T09:00:00.000Z")
    assert take(message) is Outcome.UNPROCESSABLE
    assert not InboxAction.objects.exists()
    assert captured_logs.records[-1]["code"] == "TIMESTAMP_INVALID"


@pytest.mark.parametrize(
    "text",
    [
        '{"ver": 1, "ver": 1, "type": "flag"}',  # a duplicate key
        '{"ver": 1, "type": "flag", "code": "X\\u0000"}',  # a NUL, which PostgreSQL can't store
        "[1, 2",  # not JSON
        '{"ver": 1, "type": "action"}',  # its schema
        '{"ver": 2, "type": "action"}',
    ],
)
def test_a_message_that_cant_be_read_by_id_is_left_on_the_queue(text, captured_logs):
    assert take(text) is Outcome.UNPROCESSABLE
    assert not (InboxAction.objects.exists() or InboxCommand.objects.exists() or FlagNotice.objects.exists())
    (record,) = captured_logs.records
    assert (record["event"], record["code"], record["message_id"]) == (
        "inbox.unprocessable",
        "MESSAGE_INVALID",
        MESSAGE_ID,
    )


def test_a_row_the_database_refuses_is_left_on_the_queue(monkeypatch):
    """Never mistaken for a duplicate, so it is never deleted unstored."""
    message = delivered("vault-dedup-by-action-id")
    monkeypatch.setattr(intake, "parse_timestamp", lambda text: None)  # received_at may not be null
    assert take(message) is Outcome.UNPROCESSABLE
    assert not InboxAction.objects.exists()


@pytest.fixture
def inbox(settings):
    with mock_aws():
        client = aws.client("sqs")
        url = client.create_queue(QueueName=settings.VAULT.inbox_queue)["QueueUrl"]
        yield client, url


def waiting(client, url) -> int:
    attributes = client.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    )["Attributes"]
    return sum(int(v) for v in attributes.values())


def test_receive_deletes_what_it_stored_and_leaves_what_it_couldnt(inbox):
    client, url = inbox
    client.send_message(QueueUrl=url, MessageBody=body(delivered("vault-dedup-by-action-id")))
    client.send_message(QueueUrl=url, MessageBody="not json")
    assert intake.receive(InboxQueue(client), wait_seconds=0) == intake.Received(count=2, left=1)
    assert InboxAction.objects.count() == 1
    assert waiting(client, url) == 1


class FailingReceive(InboxQueue):
    def receive(self, wait_seconds):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "secret queue url"}}, "ReceiveMessage")


def test_a_receive_sqs_refuses_is_reported_as_failed(inbox, captured_logs):
    """Not as an empty queue, so the loop pauses rather than spins."""
    assert intake.receive(FailingReceive(inbox[0]), wait_seconds=0) == intake.Received(0, 0, failed=True)
    (record,) = captured_logs.records
    assert (record["event"], record["error_code"]) == ("inbox.receive_failed", "AccessDenied")
    captured_logs.assert_clean("secret queue url")


class FailingDelete(InboxQueue):
    def delete(self, message):
        raise ClientError({"Error": {"Code": "InternalError", "Message": "secret queue url"}}, "DeleteMessage")


def test_a_message_whose_delete_fails_comes_back_as_a_duplicate(inbox, captured_logs):
    """The row is written first, so losing the delete loses nothing (04 V1c)."""
    client, url = inbox
    message = delivered("vault-dedup-by-action-id")
    client.send_message(QueueUrl=url, MessageBody=body(message))
    intake.receive(FailingDelete(client), wait_seconds=0)
    assert InboxAction.objects.get().action_id == message["action_id"]
    (failed,) = [r for r in captured_logs.records if r["event"] == "inbox.delete_failed"]
    assert failed["error_code"] == "InternalError"
    captured_logs.assert_clean("secret queue url")
    assert waiting(client, url) == 1
    # SQS delivers it again after its visibility timeout: it changes nothing.
    assert take(message) is Outcome.DUPLICATE
    assert InboxAction.objects.count() == 1

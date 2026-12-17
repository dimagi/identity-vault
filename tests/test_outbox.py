"""Publishing a vault's transport key on the outbox (07 §6.3), against moto's SQS in-process.

The message is checked field by field against 07 §6.3, and with identity-protocols'
`check_message("outbox", …)`, which applies PR1a's schemas.
"""

import base64
import json
import re
import uuid
from datetime import UTC, datetime

import pytest
from identity_protocols import messages
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import Vault
from identity_vault.core.vault_keys import create_vault_keys, transport_key_message
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.outbox import InvalidMessage, Outbox, OutboxUnavailable, timestamp, transport_key_published

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_" + "h" * 26
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


@pytest.fixture
def sqs(settings):
    with mock_aws():
        client = aws.client("sqs")
        client.create_queue(QueueName=settings.VAULT.outbox_queue)
        yield client


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


def received(sqs, settings) -> list[dict]:
    url = sqs.get_queue_url(QueueName=settings.VAULT.outbox_queue)["QueueUrl"]
    messages = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10).get("Messages", [])
    return [json.loads(m["Body"]) for m in messages]


def publish(command_id: str, provider, outbox: Outbox, now: datetime | None = None):
    """`create_vault`'s key work and first reply, as the worker does them, sent at once."""
    now = now or datetime.now(UTC)
    key = create_vault_keys(VAULT_ID, provider, now=now)
    outbox.send(transport_key_message(key, command_id, now))
    return key


def test_the_key_is_published_as_07_says(sqs, settings, provider, captured_logs):
    command_id = str(uuid.uuid4())
    key = publish(command_id, provider, Outbox(sqs))
    (message,) = received(sqs, settings)
    assert set(message) == {
        "ver",
        "type",
        "vault_id",
        "kid",
        "alg",
        "public_key",
        "signature",
        "published_at",
        "command_id",
    }
    assert message["ver"] == 1 and message["type"] == "transport_key_published"
    assert (message["vault_id"], message["kid"], message["command_id"]) == (VAULT_ID, f"{VAULT_ID}:t1", command_id)
    assert message["alg"] == "RSA-OAEP-256"
    assert message["signature"] is None
    assert TIMESTAMP.fullmatch(message["published_at"])
    assert BASE64URL.fullmatch(message["public_key"])  # base64url, no padding
    padded = message["public_key"] + "=" * (-len(message["public_key"]) % 4)
    assert base64.urlsafe_b64decode(padded) == key.public_key == provider.transport_public_key(key.kid)
    messages.check_message("outbox", message)
    (sent,) = [r for r in captured_logs.records if r["event"] == "outbox.sent"]
    assert (sent["type"], sent["kid"], sent["command_id"]) == ("transport_key_published", key.kid, command_id)


def test_the_given_time_stamps_a_new_vault_and_the_message(sqs, settings, provider):
    now = datetime(2027, 1, 15, 9, 12, 3, 120000, tzinfo=UTC)
    publish(str(uuid.uuid4()), provider, Outbox(sqs), now=now)
    (message,) = received(sqs, settings)
    assert message["published_at"] == "2027-01-15T09:12:03.120Z"
    assert Vault.objects.get(vault_id=VAULT_ID).created_at == now


def test_a_repeated_command_publishes_the_same_key_again(sqs, settings, provider):
    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    publish(first, provider, Outbox(sqs))
    publish(second, provider, Outbox(sqs))
    messages = received(sqs, settings)
    assert len(messages) == 2
    assert {m["public_key"] for m in messages} == {messages[0]["public_key"]}
    assert {m["command_id"] for m in messages} == {first, second}


@pytest.mark.parametrize("command_id", ["", "not-a-uuid", str(uuid.uuid4()).upper(), str(uuid.uuid1())])
def test_a_malformed_command_id_is_refused(sqs, provider, command_id):
    key = create_vault_keys(VAULT_ID, provider)
    with pytest.raises(InvalidMessage):
        transport_key_message(key, command_id, datetime(2027, 1, 15, tzinfo=UTC))


def test_an_unreachable_outbox_raises_and_logs_the_code_without_the_aws_error(sqs, provider, captured_logs):
    command_id = str(uuid.uuid4())
    with pytest.raises(OutboxUnavailable) as raised:
        publish(command_id, provider, Outbox(sqs, queue_name="no-such-queue"))
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert raised.value.code == "AWS.SimpleQueueService.NonExistentQueue"
    (failed,) = [r for r in captured_logs.records if r["event"] == "outbox.send_failed"]
    assert (failed["error_code"], failed["command_id"]) == (raised.value.code, command_id)
    captured_logs.assert_clean("no-such-queue")


def test_timestamps_are_utc_milliseconds_with_z():
    assert timestamp(datetime(2027, 1, 15, 9, 12, 3, 120456, tzinfo=UTC)) == "2027-01-15T09:12:03.120Z"
    with pytest.raises(InvalidMessage):
        timestamp(datetime(2027, 1, 15))


def test_only_wrapped_messages_are_sent(sqs):
    with pytest.raises(InvalidMessage):
        Outbox(sqs).send({"type": "transport_key_published"})
    with pytest.raises(InvalidMessage):
        transport_key_published(VAULT_ID, f"{VAULT_ID}:t1", b"spki", "x", datetime.now(UTC))
    with pytest.raises(InvalidMessage):
        transport_key_published(VAULT_ID, f"{VAULT_ID}:t1", b"", str(uuid.uuid4()), datetime.now(UTC))

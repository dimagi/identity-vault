"""Taking PersonalID's messages off the inbox into the database (04 V1c; 07 §6.2).

Each SQS message is parsed with identity-protocols' strict parser and checked as PersonalID's sender
checked it (`check_message("inbox", …)`). It is then written to its table in one short transaction,
keyed by its own ID: an action by `action_id`, a command by `command_id`, a flag notice by
`flag_id`. Only after that commits is the SQS message deleted. So a worker killed in between loses
nothing: the message comes back, and its ID is already there.

- **A new message** is stored to be processed. An action whose `action_id` or `envelope_sha256`
  doesn't match its envelope, or a command whose arguments the vault refuses, is stored with that
  code (`intake_code`), so it is still answered (rejected) and, for an action, flagged.
- **A message whose ID is already stored** is a redelivery or a re-send: it changes nothing, and
  is deleted.
- **A flag notice** is recorded whole here, and gets no reply (D47 item 7). Its vault-log entry names
  it by its flag ID and envelope digest, and its code if the code is one the vault knows: its IDs are
  PersonalID's claims, which may name someone else's key, and the log can't be deleted.
- **A message that can't be stored by its ID** is left on the queue, logged by its SQS message ID
  only, and the inbox's redrive policy moves it to the dead-letter queue after 5 receives (07 §6.1):
  one that isn't strict JSON or fails its schema (`MESSAGE_INVALID`), one with a timestamp the schema
  allows but the calendar doesn't, such as 30 February (`TIMESTAMP_INVALID`), and one the database
  refuses (`STORE_REFUSED`).

`receive` reports a receive SQS refused, so the loop can pause rather than spin.
"""

import enum
import logging
from typing import NamedTuple

from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings
from django.db import IntegrityError, transaction
from identity_protocols import encoding, messages, resources
from identity_protocols.errors import Code, ProtocolError

from identity_vault import aws, ids, logs
from identity_vault.core.models import FlagNotice, InboxAction, InboxCommand, LogEvent, Vault
from identity_vault.outbox import parse_timestamp

log = logging.getLogger("identity_vault.intake")
logs.register_events(
    "inbox.received", "inbox.duplicate", "inbox.unprocessable", "inbox.receive_failed", "inbox.delete_failed"
)

LONG_POLL_SECONDS = 10
# A long poll waits up to LONG_POLL_SECONDS before SQS replies, so the read timeout is longer.
RECEIVE_READ_TIMEOUT_SECONDS = LONG_POLL_SECONDS + 5
MAX_MESSAGES = 10  # SQS's limit per receive
# Codes that refuse a message the vault still stores and answers (identity-protocols' check_message).
STORED_ACTION_CODES = {Code.ACTION_ID_MISMATCH, Code.ENVELOPE_SHA256_MISMATCH}
STORED_COMMAND_CODES = {Code.ARGS_INVALID}
# The flagged codes PersonalID refuses with, which its flag notices carry (05 §7.1).
KNOWN_FLAG_CODES = frozenset(
    entry["code"] for entry in resources.constant("codes")["submission"]["codes"] if entry.get("flagged")
)
# The vault's own codes for a message it can't store.
TIMESTAMP_INVALID = "TIMESTAMP_INVALID"
STORE_REFUSED = "STORE_REFUSED"


class Received(NamedTuple):
    count: int  # messages received
    left: int  # of those, left on the queue: they couldn't be stored
    failed: bool = False  # SQS refused the receive, or couldn't be reached


class Outcome(enum.Enum):
    NEW = "new"
    DUPLICATE = "duplicate"
    UNPROCESSABLE = "unprocessable"


class InboxQueue:
    """The inbox, or its dead-letter queue: a queue the worker receives from and deletes from."""

    def __init__(self, client=None, *, dead_letter: bool = False):
        self._client = client
        self._queue_name = settings.VAULT.inbox_dlq_queue if dead_letter else settings.VAULT.inbox_queue
        self.name = "inbox_dlq" if dead_letter else "inbox"  # for the log
        self._url: str | None = None

    def receive(self, wait_seconds: int) -> list[dict]:
        """Up to 10 messages, each with "Body", "MessageId" and "ReceiptHandle"; none if none came."""
        response = self._sqs.receive_message(
            QueueUrl=self._queue_url(), MaxNumberOfMessages=MAX_MESSAGES, WaitTimeSeconds=wait_seconds
        )
        return response.get("Messages", [])

    def delete(self, message: dict) -> None:
        self._sqs.delete_message(QueueUrl=self._queue_url(), ReceiptHandle=message["ReceiptHandle"])

    @property
    def _sqs(self):
        if self._client is None:
            self._client = aws.client("sqs", read_timeout=RECEIVE_READ_TIMEOUT_SECONDS)
        return self._client

    def _queue_url(self) -> str:
        if self._url is None:
            self._url = self._sqs.get_queue_url(QueueName=self._queue_name)["QueueUrl"]
        return self._url


def receive(queue: InboxQueue, *, wait_seconds: int) -> Received:
    """Take one batch off `queue` into the database."""
    try:
        batch = queue.receive(wait_seconds)
    except (BotoCoreError, ClientError) as error:
        log.warning("inbox.receive_failed", extra={"queue": queue.name, "error_code": _error_code(error)})
        return Received(0, 0, failed=True)
    left = 0
    for message in batch:
        outcome = ingest(message["Body"], message_id=message["MessageId"], queue=queue.name)
        if outcome is Outcome.UNPROCESSABLE:
            left += 1
        else:
            try:
                queue.delete(message)
            except (BotoCoreError, ClientError) as error:
                # It comes back after its visibility timeout, and is then a duplicate.
                extra = {
                    "queue": queue.name,
                    "error_code": _error_code(error),
                    **logs.checked(message_id=message["MessageId"]),
                }
                log.warning("inbox.delete_failed", extra=extra)
    return Received(len(batch), left)


def ingest(body: str, *, message_id: str, queue: str = "inbox") -> Outcome:
    """Store one inbox message, once, by its own ID."""
    code = None
    try:
        # identity-protocols' `parse_message` runs these two steps, but drops the message when the check
        # fails, and a message refused with a stored code is still stored, by its ID, and answered.
        message = encoding.loads(body)
        messages.check_message("inbox", message)
    except ValueError:
        return _unprocessable(Code.MESSAGE_INVALID, message_id, queue)
    except ProtocolError as error:
        if error.code not in STORED_ACTION_CODES | STORED_COMMAND_CODES:
            return _unprocessable(error.code, message_id, queue)
        code = error.code
    store = {"action": _store_action, "command": _store_command, "flag": _store_flag}[message["type"]]
    try:
        with transaction.atomic():
            created = store(message, code)
    except ValueError:
        return _unprocessable(TIMESTAMP_INVALID, message_id, queue)
    except IntegrityError:
        # Not a duplicate (get_or_create returns those) but a row the database refuses: a format the
        # schema allows and a constraint doesn't. Left on the queue, so it isn't lost.
        return _unprocessable(STORE_REFUSED, message_id, queue)
    if not created:
        # Its ID is already stored: a redelivery, or PersonalID sending it again (D47).
        log.info("inbox.duplicate", extra={"queue": queue, "type": message["type"], **_ids(message)})
        return Outcome.DUPLICATE
    log.info("inbox.received", extra={"queue": queue, "type": message["type"], **_ids(message)})
    return Outcome.NEW


def _store_action(message: dict, code: str | None) -> bool:
    _, created = InboxAction.objects.get_or_create(
        action_id=message["action_id"],
        defaults={
            "submitter_uaid": message["submitter_uaid"],
            "received_at": parse_timestamp(message["received_at"]),
            "envelope_sha256": message["envelope_sha256"],
            "envelope": message["envelope"],
            "intake_code": code,
        },
    )
    return created


def _store_command(message: dict, code: str | None) -> bool:
    _, created = InboxCommand.objects.get_or_create(
        command_id=message["command_id"],
        defaults={
            "command": message["command"],
            "issued_at": parse_timestamp(message["issued_at"]),
            "issued_by_kind": message["issued_by"]["kind"],
            "issued_by_ref": message["issued_by"]["ref"],
            "message": message,
            "intake_code": code,
        },
    )
    return created


def _store_flag(message: dict, code: str | None) -> bool:
    notice, created = FlagNotice.objects.get_or_create(
        flag_id=message["flag_id"],
        defaults={
            "code": message["code"],
            "vault_id": message["vault_id"],
            "application_id": message["application_id"],
            "submitter_uaid": message["submitter_uaid"],
            "received_at": parse_timestamp(message["received_at"]),
            "action_type": message["action_type"],
            "action_id": message.get("action_id"),
            "vault_key": message.get("vault_key"),
            "related_action_id": message.get("related_action_id"),
            "envelope_sha256": message["envelope_sha256"],
        },
    )
    if not created:
        return False
    # The IDs are PersonalID's claims, so they stay out of the log, which can't be deleted; so does a
    # code the vault doesn't know, which PersonalID could have filled with anything.
    LogEvent.objects.create(
        vault=Vault.objects.filter(vault_id=notice.vault_id).first(),
        kind=LogEvent.Kind.FLAG,
        actor_kind=LogEvent.ActorKind.UAID,
        actor_ref=notice.submitter_uaid,
        flag_id=notice.flag_id,
        action_type=notice.action_type,
        envelope_sha256=notice.envelope_sha256,
        code=notice.code if notice.code in KNOWN_FLAG_CODES else None,
    )
    return True


def _unprocessable(code: str, message_id: str, queue: str) -> Outcome:
    log.warning("inbox.unprocessable", extra={"queue": queue, "code": code, **logs.checked(message_id=message_id)})
    return Outcome.UNPROCESSABLE


def _ids(message: dict) -> dict:
    return logs.checked(**{f: message[f] for f in ("action_id", "command_id", "flag_id", "command") if f in message})


def _error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        return code if ids.matches(ids.SERVICE_ERROR_CODE, code) else "unknown"
    return "connection"

"""What the vault sends PersonalID on the outbox (07 §6.3): the messages and the queue.

Every message is compact JSON with the inbox's wrapper, `{"ver": 1, "type": …}`, and holds no
metadata or biometric data (D30). Each builder checks its message with identity-protocols'
`check_message("outbox", …)`, PersonalID's own check, so the vault never sends one PersonalID would
leave unapplied.

Delivery is at least once, and only after the change a message reports has committed. The action
worker writes each message in the transaction that makes the change, and sends it after the commit,
until the outbox takes it (`worker.sending`). PersonalID applies each message once, by its ID
(07 §6.4); for `transport_key_published`, by `kid`.

This module builds and sends messages and knows nothing of the vault's records: the code that does
the work decides what to send.
"""

import base64
import json
import logging
import re
from datetime import UTC, datetime

from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings
from identity_protocols import messages
from identity_protocols.errors import ProtocolError

from identity_vault import aws, ids, logs

log = logging.getLogger("identity_vault.outbox")
logs.register_events("outbox.sent", "outbox.send_failed")

VERSION = 1
# The transport key's algorithm as `transport_key_published` names it: JOSE's name for RSA-OAEP with
# SHA-256 (05 §2). The config's own `alg` is a different constant (07 §3.2, review B2.5).
TRANSPORT_KEY_ALG = "RSA-OAEP-256"


class InvalidMessage(ValueError):
    def __init__(self) -> None:
        super().__init__("invalid outbox message")


class OutboxUnavailable(Exception):
    """The outbox couldn't be reached or refused the message; it waits for the next flush.
    `code` is SQS's error code, or `connection`; never its message, which names the queue."""

    def __init__(self, code: str):
        self.code = code if ids.matches(ids.SERVICE_ERROR_CODE, code) else "unknown"
        super().__init__("outbox unavailable")


def timestamp(moment: datetime) -> str:
    """07's timestamps: RFC 3339 in UTC, in milliseconds, ending in `Z`."""
    if moment.tzinfo is None:
        raise InvalidMessage()
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_TIMESTAMP = re.compile(
    r"(?P<base>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.(?P<fraction>[0-9]{1,9}))?Z"
)


def parse_timestamp(text: str) -> datetime:
    """A timestamp as 07 sends them: UTC, ending in `Z`, with 0 to 9 fractional digits. Kept to the
    microsecond, as PostgreSQL does."""
    match = _TIMESTAMP.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise ValueError("invalid timestamp")
    microseconds = int((match["fraction"] or "")[:6].ljust(6, "0"))
    return datetime.fromisoformat(match["base"] + "+00:00").replace(microsecond=microseconds)


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def check(message: dict) -> dict:
    """The message, if PersonalID would accept it (identity-protocols' outbox schemas and rules)."""
    try:
        messages.check_message("outbox", message)
    except ProtocolError:
        raise InvalidMessage() from None
    return message


def transport_key_published(
    vault_id: str, kid: str, public_key: bytes, command_id: str, published_at: datetime
) -> dict:
    """07 §6.3's `transport_key_published` for the key `kid` (its public half as SPKI DER), caused by
    the `create_vault` or `rotate_transport_key` command named by `command_id`. `signature` is
    reserved, and null until keys are signed (D46)."""
    if not ids.matches(ids.UUID4, command_id) or not isinstance(public_key, bytes) or not public_key:
        raise InvalidMessage()
    return check(
        {
            "ver": VERSION,
            "type": "transport_key_published",
            "vault_id": vault_id,
            "kid": kid,
            "alg": TRANSPORT_KEY_ALG,
            "public_key": base64url(public_key),
            "signature": None,
            "published_at": timestamp(published_at),
            "command_id": command_id,
        }
    )


def action_result(action_id: str, result: dict) -> dict:
    """07 §6.3's `action_result`: the action's result object (05 §6), unchanged."""
    return check({"ver": VERSION, "type": "action_result", "action_id": action_id, "result": result})


def command_result(
    command_id: str, command: str, status: str, code: str | None, processed_at: datetime, result: dict | None
) -> dict:
    """07 §6.3's `command_result`: `ok` with the command's result, `rejected` with a code, or `error`."""
    return check(
        {
            "ver": VERSION,
            "type": "command_result",
            "command_id": command_id,
            "command": command,
            "status": status,
            "code": code,
            "processed_at": timestamp(processed_at),
            "result": result,
        }
    )


def entry_reinstated(vault_id: str, vault_key: str, undone: str, occurred_at: datetime) -> dict:
    """07 §6.3's `entry_reinstated`: an operator undid a delete within its window, and the entry
    matches again (D47, D53). `undone` is
    the delete's action ID, or its `delete_entry` command's ID."""
    return check(
        {
            "ver": VERSION,
            "type": "entry_reinstated",
            "vault_id": vault_id,
            "vault_key": vault_key,
            "undone": undone,
            "occurred_at": timestamp(occurred_at),
        }
    )


class Outbox:
    """The vault's outbox queue. Its URL is looked up once, by the configured queue name."""

    def __init__(self, client=None, queue_name: str | None = None):
        self._client = client
        self._queue_name = queue_name or settings.VAULT.outbox_queue
        self._url: str | None = None

    def send(self, message: dict) -> None:
        if message.get("ver") != VERSION or not isinstance(message.get("type"), str):
            raise InvalidMessage()
        ids_logged = logs.checked(
            **{f: message[f] for f in ("vault_id", "kid", "command_id", "action_id") if f in message}
        )
        try:
            self._sqs.send_message(QueueUrl=self._queue_url(), MessageBody=encode(message))
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
        except BotoCoreError:
            code = "connection"
        else:
            log.info("outbox.sent", extra={"type": message["type"], **ids_logged})
            return
        # Raised here, outside the handler, so the AWS error (whose message names the queue) isn't chained.
        failure = OutboxUnavailable(code)
        log.warning("outbox.send_failed", extra={"type": message["type"], "error_code": failure.code, **ids_logged})
        raise failure

    @property
    def _sqs(self):
        if self._client is None:
            self._client = aws.client("sqs")
        return self._client

    def _queue_url(self) -> str:
        if self._url is None:
            self._url = self._sqs.get_queue_url(QueueName=self._queue_name)["QueueUrl"]
        return self._url


def encode(message: dict) -> str:
    """A message as compact ASCII JSON, the form every outbox message travels in."""
    return json.dumps(message, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

"""Sending to the outbox only after the change a message reports has committed (04 V1c).

`queue` writes the message as an `OutgoingMessage` row in the caller's transaction, so it exists
exactly when the change commits: a rolled-back change leaves nothing to send. The worker's loop
calls `flush` at the end of each pass, after the pass's work has committed. It sends the rows in
the order they were written, deleting each once the outbox has taken it. If the outbox can't be
reached, the rest wait for the next pass.

A message is sent at least once. If the process dies after the send but before the row's delete
commits, it is sent again; PersonalID applies each message once, by its ID (07 §6.4).
"""

import json
import logging
import threading

from django.db import transaction

from identity_vault import logs
from identity_vault.core.models import OutgoingMessage
from identity_vault.outbox import Outbox, OutboxUnavailable, encode

log = logging.getLogger("identity_vault.sending")
logs.register_events("outbox.waiting")

FLUSH_LIMIT = 500  # messages per flush, so one pass never sends for long


def queue(message: dict) -> None:
    """Write `message`, already built and checked by `outbox`, to be sent after the current
    transaction commits."""
    OutgoingMessage.objects.create(message_type=message["type"], body=encode(message))


def flush(outbox: Outbox | None = None, *, stopping: threading.Event | None = None) -> int:
    """Send the messages waiting, oldest first, and return how many were sent. Stops at the first the
    outbox doesn't take (`Outbox.send` logs it), after `FLUSH_LIMIT`, or when the worker is stopping."""
    outbox = outbox if outbox is not None else Outbox()
    sent = 0
    while sent < FLUSH_LIMIT and not (stopping is not None and stopping.is_set()):
        with transaction.atomic():
            # Held while sending, so two workers never send one row at once.
            row = OutgoingMessage.objects.select_for_update(skip_locked=True).order_by("pk").first()
            if row is None:
                break
            try:
                outbox.send(json.loads(row.body))  # the vault's own encoding of a checked message
            except OutboxUnavailable:
                log.info("outbox.waiting", extra={"count": OutgoingMessage.objects.count()})
                break
            row.delete()
        sent += 1
    return sent

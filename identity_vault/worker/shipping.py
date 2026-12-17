"""Copying the vault log to its bucket, each pass (04 V1d; 08 §8; `vault_log`).

`ship` copies the events not copied yet, oldest first. Each is locked while it is copied, skipping
one another worker holds, so two workers never copy one event at once; it is marked `shipped_at`
once the bucket has taken it. If the bucket can't be reached, the rest wait for the next pass, and
`log.ship_failed` says so, by S3's error code only.

Results don't wait for their events' copies (D53): the outbox is sent as before, and an event is
copied on the pass that writes it, or the next one the bucket is reachable on. A database restored
from before a copy can therefore lose a delete PersonalID was told of (09 item 20).
"""

import logging
import threading

from django.db import transaction
from django.db.models.functions import Now

from identity_vault import logs
from identity_vault.core.models import LogEvent
from identity_vault.vault_log import LogBucket, LogBucketUnavailable

log = logging.getLogger("identity_vault.shipping")
logs.register_events("log.shipped", "log.ship_failed")

SHIP_LIMIT = 500  # events per pass, so one pass never copies for long


def ship(bucket: LogBucket | None = None, *, stopping: threading.Event | None = None) -> int:
    """Copy the events waiting, oldest first; returns how many were copied."""
    bucket = bucket if bucket is not None else LogBucket()
    shipped = 0
    while shipped < SHIP_LIMIT and not (stopping is not None and stopping.is_set()):
        with transaction.atomic():
            event = (
                LogEvent.objects.select_for_update(skip_locked=True, of=("self",))
                .select_related("vault")
                .filter(shipped_at__isnull=True)
                .order_by("pk")
                .first()
            )
            if event is None:
                break
            try:
                bucket.put(event)
            except LogBucketUnavailable as failure:
                log.warning("log.ship_failed", extra={"error_code": failure.code})
                break
            LogEvent.objects.filter(pk=event.pk).update(shipped_at=Now())
        shipped += 1
    if shipped:
        log.info("log.shipped", extra={"count": shipped})
    return shipped

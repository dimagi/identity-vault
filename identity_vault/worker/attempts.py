"""Taking inbox rows to work on, one worker per row, and what to do when the work fails.

`claim` takes the oldest row that is due, skipping rows another worker holds, and commits a new
attempt before any work starts: one more attempt, and a time before which no worker takes the row
again. That time is the row's lease. If the worker dies mid-work, its transaction rolls back and
another worker takes the row once the lease is up.

`classify` is the one failure policy for actions and commands. Work that fails is either retried
after its lease, or answered `error` now (05 §6):
- a key-service failure a retry can fix (a throttle, an outage) is retried, until `HORIZON`;
- a key error no retry fixes (a disabled key, an access refusal, a key record that doesn't match
  the key service) is answered `error` now (V1b's review);
- anything else (a database refusal of the row's own data, or a bug) is retried until `HORIZON`,
  then answered `error`, so a fix can still save it but nothing is retried for ever.

The horizon counts from the row's first attempt in its current wait: a parked verify starts again
when its enrolment resumes it.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import models, transaction

from identity_vault import ids
from identity_vault.core.models import InboxState
from identity_vault.core.vault_keys import KeyRecordMismatch, VaultNotActive
from identity_vault.keys import CorruptKey, DecryptFailed, InvalidKeyInput, KeyServiceError, UnknownKey

FIRST_BACKOFF = timedelta(seconds=30)
LONGEST_BACKOFF = timedelta(minutes=15)
# Long enough that a KMS or network outage of a few hours ends in retries, not errors.
HORIZON = timedelta(hours=24)

# Errors no retry fixes, so the work is answered `error` at once.
PERMANENT_ERRORS = (UnknownKey, CorruptKey, InvalidKeyInput, DecryptFailed, KeyRecordMismatch, VaultNotActive)
UNEXPECTED = "unexpected"  # the error code anything else is retried under


@dataclass(frozen=True)
class Failure:
    retry: bool
    code: str  # a service's error code, an exception's class name, or `unexpected`


def backoff(attempt: int) -> timedelta:
    """30 seconds after the first attempt, doubling, at most 15 minutes."""
    return min(FIRST_BACKOFF * 2 ** min(attempt - 1, 10), LONGEST_BACKOFF)


def claim(model: type[models.Model], now: datetime, order: tuple[str, ...]) -> int | None:
    """The primary key of the next due row of `model`, with its attempt committed; None if none."""
    with transaction.atomic():
        row = (
            model.objects.select_for_update(skip_locked=True)
            .filter(state=InboxState.RECEIVED, next_attempt_at__lte=now)
            .order_by(*order)
            .first()
        )
        if row is None:
            return None
        row.attempts += 1
        row.first_attempt_at = row.first_attempt_at or now
        row.next_attempt_at = now + backoff(row.attempts)
        row.save(update_fields=["attempts", "first_attempt_at", "next_attempt_at"])
        return row.pk


def classify(error: Exception, row, now: datetime) -> Failure:
    """Whether the row's failed work is retried later, or answered `error` now."""
    if isinstance(error, PERMANENT_ERRORS):
        return Failure(retry=False, code=type(error).__name__)
    if isinstance(error, KeyServiceError):
        code, retryable = error.code, error.retryable
    else:
        code, retryable = UNEXPECTED, True
    code = code if ids.matches(ids.SERVICE_ERROR_CODE, code) else UNEXPECTED
    return Failure(retry=retryable and not past_horizon(row, now), code=code)


def past_horizon(row, now: datetime) -> bool:
    return row.first_attempt_at is not None and now - row.first_attempt_at >= HORIZON

"""Deletes: taking effect, holding, releasing, undoing and purging (04 V1d; 05 §5, §7.3; D33, D36, D47,
D53). Every change to a delete's state is made here, under the vault key's lock
(`locks.lock_vault_key`), which the caller holds.

**A delete takes effect** when the worker processes it, whoever sent it, and is recorded as a
`Deletion` and in the vault log, naming who sent it: a device delete its submitter's `uaid`, an
admin delete PersonalID's admin by primary key (R8). A device delete's case is checked by the caller
first (`CASE_MISMATCH`); an admin delete names no case (D47).
- An **active entry** is withdrawn: it leaves matching at once and keeps its key material until it
  is purged.
- A vault key with **no entry** is pre-tombstoned, so a later enrolment is discarded (D33).
- A key **already withdrawn or pre-tombstoned** stays so, and the delete is recorded too. An entry
  stays withdrawn while any of its deletes stands, so undoing one never reverses another.
- Every verify parked on the key is answered `ENTRY_WITHDRAWN`, unscored.

**The delete rate limit (D36, D53)** holds a device delete that would be its submitter's
`deletes_per_submitter_hour + 1`th in a rolling hour (the 11th by default), or, if its submitter
didn't enrol the entry, their `non_enroller_deletes_per_submitter_day + 1`th such delete in 24 hours
(the 4th). Every device delete recorded counts, held, released and undone ones included. Admin
deletes never count and are never held (D47); a pre-tombstone's enroller isn't known, so it never
counts as a non-enroller's. The count and the delete are made under the submitter's lock
(`locks.lock_submitter_deletes`), so two deletes racing on two workers can't both slip under it.

**A held delete** has taken effect, its entry out of matching, but waits for an operator: its action
has no answer yet (`InboxState.HELD`), and it gives its entry no purge time. An operator
**releases** it (`release`): it is answered `ok`, as of when it took effect, and joins the purge.

**The purge** (`purge_due`), a step in each pass, removes a withdrawn entry's wrapped data key,
nonce and ciphertext together, so its templates can't be recovered (05 §5). An entry's purge time is
72 hours (`UNDO_WINDOW`) after the earliest of its standing deletes that isn't held, or the release
time if that is later: `purge_time`. An entry whose only standing deletes are held has none.

**An undo** (`undo`) reverses one delete within its own window: until its purge time, or, if held,
any time before its release (`undo_deadline`). A held delete is first answered `ok`. The entry
matches again only when none of its deletes is left standing, and `entry_reinstated` then tells
PersonalID; a pre-tombstone is removed then, unless it has already discarded an enrolment, which
can't be brought back.

**Alarms** (`report_overdue`), each pass: `purge.overdue`, entries still holding key material an
hour past their purge time, and `delete.held_overdue`, deletes held over 7 days. Neither acts by
itself; each is for an alarm (I1a) and V3's report.
"""

import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction

from identity_vault import logs, outbox
from identity_vault.config import Limits
from identity_vault.core.models import (
    ActionType,
    ActorKind,
    DecisionRun,
    DeleteSource,
    Deletion,
    Entry,
    InboxAction,
    InboxState,
    LogEvent,
    OperatorDecision,
    Vault,
)
from identity_vault.worker import answers, locks, results, sending

UNDO_WINDOW = timedelta(hours=72)
PURGE_BATCH = 100  # entries per pass
PURGE_OVERDUE = timedelta(hours=1)
HELD_TOO_LONG = timedelta(days=7)

log = logging.getLogger("identity_vault.deletes")
logs.register_events("purge.done", "purge.overdue", "delete.held_overdue")

Outcome = DecisionRun.Outcome


@dataclass(frozen=True)
class Delete:
    """One delete as its sender asked for it. Build it with `device` or `admin`."""

    source: str
    vault: Vault
    vault_key: str
    reason: str
    deleted_at: datetime
    action_id: str | None = None
    submitter_uaid: str | None = None
    case_id: str | None = None
    envelope_sha256: str | None = None
    command_id: uuid.UUID | None = None
    issued_by_ref: str | None = None

    @classmethod
    def device(cls, row: InboxAction, vault: Vault, reason: str, deleted_at: datetime) -> "Delete":
        """A device's delete action, checked by the action processor."""
        return cls(
            source=DeleteSource.DEVICE,
            vault=vault,
            vault_key=row.vault_key,
            reason=reason,
            deleted_at=deleted_at,
            action_id=row.action_id,
            submitter_uaid=row.submitter_uaid,
            case_id=row.case_id,
            envelope_sha256=row.envelope_sha256,
        )

    @classmethod
    def admin(cls, vault: Vault, vault_key: str, reason: str, deleted_at: datetime, command) -> "Delete":
        """A PersonalID admin's `delete_entry` command (D47)."""
        return cls(
            source=DeleteSource.ADMIN,
            vault=vault,
            vault_key=vault_key,
            reason=reason,
            deleted_at=deleted_at,
            command_id=command.command_id,
            issued_by_ref=command.issued_by_ref,
        )


def ok() -> results.Final:
    """A delete's answer (05 §6): it took effect, at once."""
    return results.ok({"tombstoned": True})


def take_effect(delete: Delete, entry: Entry | None, limits: Limits) -> Deletion:
    """Apply `delete` to its key's `entry` (None if the key has none), holding a device delete over
    the delete rate limit, and answer the key's parked verifies. Returns the delete's record, whose
    `held_at` says if it was held."""
    enrolled = entry is not None and entry.status != Entry.Status.PRE_TOMBSTONE
    by_enroller = None
    held = False
    if delete.source == DeleteSource.DEVICE:
        by_enroller = delete.submitter_uaid == entry.enrolled_by_uaid if enrolled else None
        locks.lock_submitter_deletes(delete.vault.vault_id, delete.submitter_uaid)
        held = _over_limit(delete, by_enroller, limits)
    if entry is None:
        entry = _pre_tombstone(delete)
    elif entry.status == Entry.Status.ACTIVE:
        entry.status, entry.withdrawn_at = Entry.Status.WITHDRAWN, delete.deleted_at
        entry.save(update_fields=["status", "withdrawn_at"])
    deletion = Deletion.objects.create(
        vault=delete.vault,
        vault_key=delete.vault_key,
        source=delete.source,
        action_id=delete.action_id,
        command_id=delete.command_id,
        submitter_uaid=delete.submitter_uaid,
        by_enroller=by_enroller,
        pre_tombstoned=not enrolled,
        case_id=delete.case_id,
        reason=delete.reason,
        deleted_at=delete.deleted_at,
        held_at=delete.deleted_at if held else None,
    )
    _settle(entry)
    _log_delete(delete, LogEvent.Kind.WITHDRAW if enrolled else LogEvent.Kind.PRE_TOMBSTONE)
    if held:
        _log_delete(delete, LogEvent.Kind.HOLD)
    answers.discard_parked(delete.vault, delete.vault_key, delete.deleted_at)
    return deletion


def _over_limit(delete: Delete, by_enroller: bool | None, limits: Limits) -> bool:
    """Whether the submitter's earlier device deletes already reach a limit. The caller holds the
    submitter's lock."""
    mine = Deletion.objects.filter(
        vault=delete.vault, source=DeleteSource.DEVICE, submitter_uaid=delete.submitter_uaid
    )
    last_hour = mine.filter(deleted_at__gt=delete.deleted_at - timedelta(hours=1)).count()
    if last_hour >= limits.deletes_per_submitter_hour:
        return True
    if by_enroller is not False:
        return False
    last_day = mine.filter(by_enroller=False, deleted_at__gt=delete.deleted_at - timedelta(hours=24)).count()
    return last_day >= limits.non_enroller_deletes_per_submitter_day


def _pre_tombstone(delete: Delete) -> Entry:
    return Entry.objects.create(
        vault=delete.vault,
        vault_key=delete.vault_key,
        status=Entry.Status.PRE_TOMBSTONE,
        case_id=delete.case_id,
        delete_action_id=delete.action_id,
        deleted_at=delete.deleted_at,
        created_at=delete.deleted_at,
    )


def discarded(entry: Entry, now: datetime) -> None:
    """Record that `entry`, a pre-tombstone, has discarded an enrolment for its key."""
    if entry.discarded_enrolment_at is None:
        entry.discarded_enrolment_at = now
        entry.save(update_fields=["discarded_enrolment_at"])


def purge_time(deletion: Deletion) -> datetime | None:
    """When a delete purges its entry: 72 hours after it took effect, or when it was released if that
    is later. None while it is held."""
    if deletion.is_held:
        return None
    window_ends = deletion.deleted_at + UNDO_WINDOW
    return max(window_ends, deletion.released_at) if deletion.released_at else window_ends


def undo_deadline(deletion: Deletion) -> datetime | None:
    """When a delete can no longer be undone: its purge time. None while it is held, since a held
    delete can be undone at any age before its release."""
    return purge_time(deletion)


def _settle(entry: Entry) -> None:
    """Give a withdrawn entry its purge time from its standing deletes."""
    if entry.status != Entry.Status.WITHDRAWN or entry.purged_at is not None:
        return
    times = [t for d in _standing(entry) if (t := purge_time(d)) is not None]
    entry.purge_after = min(times) if times else None
    entry.save(update_fields=["purge_after"])


def _standing(entry: Entry):
    return Deletion.objects.filter(vault=entry.vault, vault_key=entry.vault_key).standing()


def release(deletion: Deletion, now: datetime, decision: OperatorDecision) -> str:
    """Release a held delete: answer it `ok` and let it join the purge."""
    if not deletion.is_held:
        return Outcome.NOT_HELD
    deletion.released_at = now
    deletion.save(update_fields=["released_at"])
    _settle(_entry(deletion))
    _answer_held(deletion)
    _log_decision(LogEvent.Kind.RELEASE, deletion, decision)
    return Outcome.RELEASED


def _entry(deletion: Deletion) -> Entry:
    return Entry.objects.select_for_update().get(vault=deletion.vault, vault_key=deletion.vault_key)


def _answer_held(deletion: Deletion) -> None:
    """Answer a held delete `ok`, as of when it took effect: its entry left matching then."""
    row = InboxAction.objects.select_for_update().get(action_id=deletion.action_id, state=InboxState.HELD)
    answers.finalize(row, ok(), deletion.deleted_at)


def _log_decision(kind: str, deletion: Deletion, decision: OperatorDecision) -> None:
    LogEvent.objects.create(
        vault=deletion.vault,
        kind=kind,
        action_type=ActionType.DELETE,
        actor_kind=ActorKind.OPERATOR,
        actor_ref=decision.requested_by,
        action_id=deletion.action_id,
        command_id=deletion.command_id,
        vault_key=deletion.vault_key,
        reason=decision.reason,
        decision_id=decision.decision_id,
    )


def undo(deletion: Deletion, now: datetime, decision: OperatorDecision) -> str:
    """Undo one delete within its window, reinstating the entry once none of its deletes stands."""
    if deletion.undone_at is not None:
        return Outcome.NOT_DELETED
    entry = _entry(deletion)
    if entry.purged_at is not None:
        return Outcome.PURGED
    deadline = undo_deadline(deletion)
    if deadline is not None and now >= deadline:
        return Outcome.WINDOW_CLOSED
    if entry.discarded_enrolment_at is not None:
        return Outcome.ENROLMENT_DISCARDED
    held = deletion.is_held
    deletion.undone_at = now
    deletion.save(update_fields=["undone_at"])
    if held:
        _answer_held(deletion)
    _log_decision(LogEvent.Kind.UNDO, deletion, decision)
    if _standing(entry).exists():
        _settle(entry)
        return Outcome.STILL_DELETED
    _reinstate(entry)
    sending.queue(outbox.entry_reinstated(deletion.vault.vault_id, deletion.vault_key, deletion.ref, now))
    return Outcome.UNDONE


def _reinstate(entry: Entry) -> None:
    if entry.status == Entry.Status.WITHDRAWN:
        entry.status, entry.withdrawn_at, entry.purge_after = Entry.Status.ACTIVE, None, None
        entry.save(update_fields=["status", "withdrawn_at", "purge_after"])
    elif entry.status == Entry.Status.PRE_TOMBSTONE:
        entry.delete()
    else:
        raise ValueError("an active entry has no standing delete to undo")


def _log_delete(delete: Delete, kind: str) -> None:
    if delete.source == DeleteSource.DEVICE:
        actor = {"actor_kind": ActorKind.UAID, "actor_ref": delete.submitter_uaid}
    else:
        actor = {"actor_kind": ActorKind.PERSONALID_ADMIN, "actor_ref": delete.issued_by_ref}
    LogEvent.objects.create(
        vault=delete.vault,
        kind=kind,
        action_type=ActionType.DELETE,
        action_id=delete.action_id,
        command_id=delete.command_id,
        vault_key=delete.vault_key,
        envelope_sha256=delete.envelope_sha256,
        case_id=delete.case_id,
        reason=delete.reason,
        **actor,
    )


def purge_due(now: datetime, *, batch: int = PURGE_BATCH, stopping: threading.Event | None = None) -> int:
    """Purge the withdrawn entries whose purge time has passed, oldest first. Returns how many."""
    due = Entry.objects.filter(status=Entry.Status.WITHDRAWN, purged_at__isnull=True, purge_after__lte=now)
    purged = 0
    for pk, vault_id, vault_key in list(
        due.order_by("purge_after", "pk").values_list("pk", "vault__vault_id", "vault_key")[:batch]
    ):
        if stopping is not None and stopping.is_set():
            break
        with transaction.atomic():
            # The vault key's lock first, then the row, as a delete and an undo take them.
            locks.lock_vault_key(vault_id, vault_key)
            entry = due.select_for_update().filter(pk=pk).first()
            if entry is None:
                continue  # undone meanwhile
            purge(entry, now)
            purged += 1
    if purged:
        log.info("purge.done", extra={"count": purged})
    return purged


_KEY_MATERIAL = ("at_rest_key", "wrapped_data_key", "nonce", "ciphertext")


def purge(entry: Entry, now: datetime) -> None:
    """Remove the entry's key material for good, and log it. The caller holds the vault key's lock."""
    for name in _KEY_MATERIAL:
        setattr(entry, name, None)
    entry.purged_at = now
    entry.save(update_fields=[*_KEY_MATERIAL, "purged_at"])
    LogEvent.objects.create(
        vault=entry.vault,
        kind=LogEvent.Kind.PURGE,
        actor_kind=ActorKind.SYSTEM,
        actor_ref="system",
        vault_key=entry.vault_key,
    )


def overdue_purges(now: datetime) -> int:
    """Withdrawn entries still holding key material an hour past their purge time."""
    return Entry.objects.filter(
        status=Entry.Status.WITHDRAWN, purged_at__isnull=True, purge_after__lte=now - PURGE_OVERDUE
    ).count()


def held_too_long(now: datetime) -> int:
    """Deletes held for an operator for more than `HELD_TOO_LONG`."""
    return Deletion.objects.held().filter(held_at__lte=now - HELD_TOO_LONG).count()


def report_overdue(now: datetime) -> None:
    if overdue := overdue_purges(now):
        log.warning("purge.overdue", extra={"count": overdue})
    if held := held_too_long(now):
        log.warning("delete.held_overdue", extra={"count": held})

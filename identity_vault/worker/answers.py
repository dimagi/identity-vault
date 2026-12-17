"""Answering an inbox action (05 §6; 07 §6.3): its result kept, its envelope dropped, the vault log's
entry written, and the result queued for the outbox, in the caller's transaction.

Every step that ends an action answers through here: the action processor, a delete discarding the
verifies parked on its key (`worker.deletes`), and an operator's release or undo of a held delete
(`worker.decisions`). So none of them needs another's internals.
"""

import logging
from datetime import datetime

from identity_vault import logs, outbox
from identity_vault.core.models import InboxAction, InboxState, LogEvent, Vault
from identity_vault.worker import codes, results, sending
from identity_vault.worker.results import Final

log = logging.getLogger("identity_vault.actions")
logs.register_events("action.processed", "action.rejected")


def finalize(row: InboxAction, final: Final, now: datetime) -> None:
    """Answer the action: keep its result, drop its envelope, log it, and queue the result.

    The vault log names the action by its envelope's digest, and by its action ID and vault key only
    once they have passed the ID loop (the row then names its Application), since the log can't be
    deleted."""
    result = results.result_object(row.action_id, row.action_type, row.vault_key, final, now)
    row.state = InboxState.FINAL
    row.waiting_for = None
    row.envelope = None
    row.status, row.code, row.result, row.processed_at = final.status, final.code, result, now
    row.save()
    ids_passed = row.application_id is not None
    LogEvent.objects.create(
        vault=row.vault,
        kind=LogEvent.Kind.ACTION,
        action_type=row.action_type,
        actor_kind=LogEvent.ActorKind.UAID,
        actor_ref=row.submitter_uaid,
        action_id=row.action_id if ids_passed else None,
        vault_key=row.vault_key if ids_passed else None,
        envelope_sha256=row.envelope_sha256,
        case_id=row.case_id,
        code=final.code,
    )
    sending.queue(outbox.action_result(row.action_id, result))
    status = {"status": final.status, **({"code": final.code} if final.code else {})}
    log.info("action.rejected" if final.code else "action.processed", extra=ids(row, **status))


def discard_parked(vault: Vault, vault_key: str, now: datetime) -> None:
    """Answer the key's parked verifies `ENTRY_WITHDRAWN`, unscored, whatever they wait for: its entry
    was deleted. The caller holds the vault key's lock."""
    for row in parked(vault, vault_key):
        finalize(row, results.rejected(codes.ENTRY_WITHDRAWN), now)


def parked(vault: Vault, vault_key: str, waiting_for: str | None = None):
    """The key's parked verifies, oldest first, each locked as it is reached, so only one envelope is
    in memory at a time. The caller holds the vault key's lock."""
    rows = InboxAction.objects.filter(state=InboxState.PARKED, vault=vault, vault_key=vault_key)
    if waiting_for is not None:
        rows = rows.filter(waiting_for=waiting_for)
    for pk in list(rows.order_by("received_at", "pk").values_list("pk", flat=True)):
        row = InboxAction.objects.select_for_update().filter(pk=pk, state=InboxState.PARKED).first()
        if row is not None:
            yield row


def ids(row: InboxAction, **extra) -> dict:
    vault_id = row.vault.vault_id if row.vault_id else None
    return {
        **logs.checked(action_id=row.action_id, type=row.action_type, vault_id=vault_id),
        **logs.checked(**extra),
    }

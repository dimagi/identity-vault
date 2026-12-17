"""Carrying out an operator's release or undo of a delete (04 V1d; 08 §5.1; D36, D47, D53).

An operator records the decision (`vault_release_held`, `vault_undo_delete`) with the operator's
database login, which the worker's can only read (04 I1a), so only an operator starts either, never a
message on the inbox. Each decision names one delete by its own ID. Each pass, before the inbox's
work, the worker carries out the decisions not yet carried out, oldest first, each once: it claims
one by recording its `DecisionRun` in the same transaction as the work, so a worker that dies midway
leaves it to the next pass. What a release or an undo does is `worker.deletes`'s.

A decision that fails is rolled back and logged (`decision.failed`, for an alarm), and the pass goes
on to the next decision and to the inbox: one bad decision never stops the vault. It is tried again
next pass. The outcome of each run is its `DecisionRun.outcome` and the `decision.carried_out` log
line; a run that changed a delete also writes a `release` or `undo` vault-log entry naming the
operator and the decision (R8).
"""

import logging
import threading

from django.db import transaction

from identity_vault import logs
from identity_vault.core.models import DecisionKind, DecisionRun, Deletion, OperatorDecision
from identity_vault.worker import deletes, locks
from identity_vault.worker.context import Context

log = logging.getLogger("identity_vault.decisions")
logs.register_events("decision.carried_out", "decision.failed")

BATCH = 100  # decisions per pass

_HANDLERS = {DecisionKind.RELEASE_HELD_DELETE: deletes.release, DecisionKind.UNDO_DELETE: deletes.undo}
_NOT_FOUND = {
    DecisionKind.RELEASE_HELD_DELETE: DecisionRun.Outcome.NOT_HELD,
    DecisionKind.UNDO_DELETE: DecisionRun.Outcome.NOT_DELETED,
}


def run_requested(ctx: Context, stopping: threading.Event | None = None) -> int:
    """Carry out the releases and undos not yet carried out; returns how many."""
    pending = OperatorDecision.objects.filter(kind__in=list(_HANDLERS), run__isnull=True)
    done = 0
    for decision in list(pending.order_by("requested_at", "pk")[:BATCH]):
        if stopping is not None and stopping.is_set():
            break
        try:
            done += _carry_out(decision, ctx)
        except Exception:  # noqa: BLE001 - logged as its class and frames; the pass goes on
            log.error("decision.failed", extra={"decision_id": str(decision.decision_id)}, exc_info=True)
    return done


def _carry_out(decision: OperatorDecision, ctx: Context) -> bool:
    now = ctx.now()
    named = _named_delete(decision).select_related("vault").first()
    with transaction.atomic():
        run, claimed = DecisionRun.objects.get_or_create(decision=decision, defaults={"claimed_at": now})
        if not claimed:
            return False  # another worker carried it out
        if named is None:
            outcome = _NOT_FOUND[decision.kind]
        else:
            # The vault key's lock, then the delete's row, read again under it.
            locks.lock_vault_key(named.vault.vault_id, named.vault_key)
            deletion = Deletion.objects.select_for_update(of=("self",)).select_related("vault").get(pk=named.pk)
            outcome = _HANDLERS[decision.kind](deletion, now, decision)
        run.outcome, run.finished_at = outcome, ctx.now()
        run.save(update_fields=["outcome", "finished_at"])
    log.info("decision.carried_out", extra={"decision_id": str(decision.decision_id), "status": outcome})
    return True


def _named_delete(decision: OperatorDecision):
    if decision.delete_action_id is not None:
        return Deletion.objects.filter(action_id=decision.delete_action_id)
    return Deletion.objects.filter(command_id=decision.delete_command_id)

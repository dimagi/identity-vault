"""Draining the inbox's dead-letter queue, when an operator asks (08 §5.3; 04 V1c).

Nobody redrives the dead-letter queue by hand: that needs the right to send to the inbox, which is
command authority. Instead an operator records a decision (`manage.py vault_request_drain`), and the
worker reads the dead-letter queue through its normal intake, so each message is checked, stored by
its ID and processed as if it had just arrived. A message that still can't be stored stays on the
dead-letter queue, logged by its SQS message ID, until its 7-day retention ends; its depth keeps
alarming meanwhile.

One worker drains at a time (`locks.drain_lock`). A drain counts as done only when the queue has
come back empty `EMPTY_POLLS` times in a row: a short receive can come back empty from a queue that
isn't (SQS's documented behaviour), so it long-polls. Then the worker records that it carried the
decision out (`DecisionRun`). A drain cut short, by a receive SQS refuses or by the worker
stopping, records nothing, so the next pass carries the decision out again.
"""

import logging
import threading

from identity_vault import logs
from identity_vault.core.models import DecisionKind, DecisionRun, OperatorDecision
from identity_vault.worker import intake, locks
from identity_vault.worker.context import Context
from identity_vault.worker.intake import InboxQueue

log = logging.getLogger("identity_vault.drain")
logs.register_events("drain.started", "drain.finished", "drain.interrupted")

WAIT_SECONDS = 2
EMPTY_POLLS = 2
# One drain reads at most this many batches of 10; a larger dead-letter queue needs another request.
MAX_BATCHES = 100


def run_requested(ctx: Context, dlq: InboxQueue, stopping: threading.Event | None = None) -> int:
    """Carry out the oldest drain decision not yet carried out. Returns how many messages it took in."""
    decision = (
        OperatorDecision.objects.filter(kind=DecisionKind.DRAIN_INBOX_DLQ, run__isnull=True)
        .order_by("requested_at", "pk")
        .first()
    )
    if decision is None:
        return 0
    with locks.drain_lock() as held:
        if not held or DecisionRun.objects.filter(decision=decision).exists():
            return 0  # another worker has it, or has just finished it
        ids = {"decision_id": str(decision.decision_id)}
        log.info("drain.started", extra=ids)
        started_at, taken, left, empty = ctx.now(), 0, 0, 0
        for _ in range(MAX_BATCHES):
            if stopping is not None and stopping.is_set():
                log.warning("drain.interrupted", extra={**ids, "count": taken})
                return taken
            received = intake.receive(dlq, wait_seconds=WAIT_SECONDS)
            if received.failed:
                log.warning("drain.interrupted", extra={**ids, "count": taken})
                return taken
            empty = empty + 1 if received.count == 0 else 0
            if empty >= EMPTY_POLLS:
                break
            taken += received.count - received.left
            left += received.left
        DecisionRun.objects.create(
            decision=decision, claimed_at=started_at, finished_at=ctx.now(), taken=taken, left=left
        )
        log.info("drain.finished", extra={**ids, "count": taken})
        return taken

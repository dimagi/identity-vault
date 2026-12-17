"""The worker's loop (04 V1c): `manage.py vault_worker` runs it.

Each pass, in order:

1. takes a batch off the inbox into the database, long-polling for up to `LONG_POLL_SECONDS`;
2. carries out an operator's request to drain the inbox's dead-letter queue, if there is one, taking
   those messages in the same way;
3. processes every due command, then every due action (D51: commands first);
4. answers the verifies parked too long;
5. sends what is waiting for the outbox, now that the pass's work has committed (`worker.sending`).

All the state is in the database, so a pass can stop anywhere: a stopped worker loses nothing, and
another, or the next, carries on. `stop()` is checked between units of work, so a transaction in
flight finishes first; the inbox's long poll, a drain batch or a send may run a few seconds more.

A pass that fails, on a database outage say, or a receive SQS refuses, is logged, and the loop waits
before the next, longer each time up to `MAX_PAUSE_SECONDS`, rather than crash or spin. A single
action or command that fails is the processing's to retry or answer; it never fails the pass.
"""

import logging
import threading

from django.db import close_old_connections

from identity_vault import logs
from identity_vault.worker import actions, commands, drain, sending
from identity_vault.worker.context import Context
from identity_vault.worker.intake import LONG_POLL_SECONDS, InboxQueue, receive

log = logging.getLogger("identity_vault.worker")
logs.register_events("worker.started", "worker.stopped", "worker.pass_failed")

FIRST_PAUSE_SECONDS = 1
MAX_PAUSE_SECONDS = 30


class Worker:
    def __init__(self, ctx: Context | None = None, inbox: InboxQueue | None = None, dlq: InboxQueue | None = None):
        self.ctx = ctx if ctx is not None else Context()
        self.inbox = inbox if inbox is not None else InboxQueue()
        self.dlq = dlq if dlq is not None else InboxQueue(dead_letter=True)
        self._stopping = threading.Event()

    def stop(self) -> None:
        self._stopping.set()

    def run_once(self, wait_seconds: int = 0) -> bool:
        """One pass. `wait_seconds` is how long the inbox may long-poll for a first message. Returns
        False if the inbox couldn't be read."""
        received = receive(self.inbox, wait_seconds=wait_seconds)
        drain.run_requested(self.ctx, self.dlq, self._stopping)
        for process_next in (commands.process_next, actions.process_next):
            while not self._stopping.is_set() and process_next(self.ctx):
                pass
        if not self._stopping.is_set():
            actions.expire_parked(self.ctx)
        sending.flush(self.ctx.outbox, stopping=self._stopping)
        return not received.failed

    def run_forever(self) -> None:
        log.info("worker.started")
        pause = FIRST_PAUSE_SECONDS
        while not self._stopping.is_set():
            try:
                healthy = self.run_once(wait_seconds=LONG_POLL_SECONDS)
            except Exception:  # noqa: BLE001 - logged as its class and frames; the worker pauses and goes on
                log.error("worker.pass_failed", exc_info=True)
                close_old_connections()  # drops a broken connection; the next query opens a new one
                healthy = False
            if healthy:
                pause = FIRST_PAUSE_SECONDS
            else:
                self._stopping.wait(pause)
                pause = min(pause * 2, MAX_PAUSE_SECONDS)
        log.info("worker.stopped")

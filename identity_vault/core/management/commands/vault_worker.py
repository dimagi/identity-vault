"""Runs the action worker (04 V1c; `worker.loop`).

    manage.py vault_worker [--once]

It runs until SIGTERM or SIGINT, then finishes the action or command in hand, and exits 0 once the
pass's inbox long poll, drain batch, send or log copy has returned too (`worker.loop`). ECS sends SIGTERM on a
deploy, so the task's stop timeout allows that: 30 seconds (04 I1b). `--once` runs a single pass
without waiting on the inbox, for a check by hand.
"""

import signal

from django.core.management.base import BaseCommand

from identity_vault.worker.loop import Worker


class Command(BaseCommand):
    help = "Run the action worker: take the inbox in, process each action and command once, and answer."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run one pass and exit.")

    def handle(self, *args, once: bool = False, **options):
        worker = Worker()
        if once:
            worker.run_once()
            return
        for signum in (signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, lambda *_: worker.stop())
        worker.run_forever()

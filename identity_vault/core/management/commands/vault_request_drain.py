"""Asks the worker to drain the inbox's dead-letter queue (08 §5.3): an operator decision.

    manage.py vault_request_drain

Run as the operator role, with the operator's database login (08 §5.1; `core.operators`). The
worker carries it out on its next pass (`worker.drain`).
"""

from django.core.management.base import BaseCommand

from identity_vault.core.models import DecisionKind
from identity_vault.core.operators import record_decision


class Command(BaseCommand):
    help = "Ask the worker to drain the inbox's dead-letter queue."

    def handle(self, *args, **options):
        record_decision(DecisionKind.DRAIN_INBOX_DLQ)

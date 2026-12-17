"""Asks the worker to drain the inbox's dead-letter queue (08 §5.3): an operator decision.

    manage.py vault_request_drain

Run as the operator role, with the operator's database login, the only one that may write
operator decisions (08 §5.1). It records the decision, and a vault-log entry naming the operator by
their IAM role session name (R8). The worker carries it out on its next pass (`worker.drain`).
"""

import logging

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from identity_vault import aws, logs
from identity_vault.core.models import DecisionKind, LogEvent, OperatorDecision

log = logging.getLogger("identity_vault.decisions")
logs.register_events("decision.recorded", "decision.refused")

EXIT_REFUSED = 2


class Command(BaseCommand):
    help = "Ask the worker to drain the inbox's dead-letter queue."

    def handle(self, *args, **options):
        operator = _session_name()
        with transaction.atomic():
            decision = OperatorDecision.objects.create(kind=DecisionKind.DRAIN_INBOX_DLQ, requested_by=operator)
            LogEvent.objects.create(
                kind=LogEvent.Kind.DRAIN,
                actor_kind=LogEvent.ActorKind.OPERATOR,
                actor_ref=operator,
                reason="inbox_dlq",
            )
        log.info("decision.recorded", extra={"decision_id": str(decision.decision_id), "check": "drain_inbox_dlq"})


def _session_name() -> str:
    """Who is asking: the session name of the role this runs as. Outside local, it must be an assumed
    role, as the operator's is."""
    arn = aws.client("sts").get_caller_identity()["Arn"]
    resource = arn.split(":", 5)[-1].split("/")
    if len(resource) == 3 and resource[0] == "assumed-role" and 0 < len(resource[2]) <= 64:
        return resource[2]
    if settings.VAULT.is_local:
        return "local"
    log.error("decision.refused", extra={"problem": "refused"})
    raise CommandError("run this as the operator role", returncode=EXIT_REFUSED)

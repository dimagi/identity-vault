"""Operator commands: naming the operator and recording a decision (08 §5.1; R8).

An operator command (`vault_request_drain`) runs as the operator role, with the operator's database
login, which may only record decisions and their vault-log entries (`core.grants`). The worker
carries each out on its next pass (`worker.drain`).

- **Who asked** is the IAM role session name of the role this runs as. Outside local it must be an
  assumed role, as the operator's is; locally it is `local`. The vault log can't be deleted, so it
  must name a role session, never a person's username or email: what an ECS operator task's session
  name is still has to be checked (08 §11).

`record_decision` writes the decision, and a vault-log entry naming the operator and the decision.
"""

import logging

from django.conf import settings
from django.core.management.base import CommandError
from django.db import transaction

from identity_vault import aws, logs
from identity_vault.core.models import LogEvent, OperatorDecision

log = logging.getLogger("identity_vault.decisions")
logs.register_events("decision.recorded", "decision.refused")

EXIT_REFUSED = 2


def operator_name() -> str:
    """Who is asking: the session name of the role this runs as."""
    arn = aws.client("sts").get_caller_identity()["Arn"]
    resource = arn.split(":", 5)[-1].split("/")
    if len(resource) == 3 and resource[0] == "assumed-role" and 0 < len(resource[2]) <= 64:
        return resource[2]
    if settings.VAULT.is_local:
        return "local"
    log.error("decision.refused", extra={"problem": "refused"})
    raise CommandError("run this as the operator role", returncode=EXIT_REFUSED)


def record_decision(kind: str) -> OperatorDecision:
    """Record a decision for the worker, and its vault-log entry."""
    operator = operator_name()
    with transaction.atomic():
        decision = OperatorDecision.objects.create(kind=kind, requested_by=operator)
        LogEvent.objects.create(
            kind=LogEvent.Kind.DRAIN,
            actor_kind=LogEvent.ActorKind.OPERATOR,
            actor_ref=operator,
            reason="inbox_dlq",
            decision_id=decision.decision_id,
        )
    log.info("decision.recorded", extra={"decision_id": str(decision.decision_id), "check": kind})
    return decision

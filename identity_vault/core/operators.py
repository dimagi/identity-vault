"""Operator commands: naming the operator and recording a decision (08 §5.1; R8).

An operator command (`vault_request_drain`, `vault_release_held`, `vault_undo_delete`) runs as the
operator role, with the operator's database login, which may only record decisions and their
vault-log entries (`core.grants`). The worker carries each out on its next pass (`worker.drain`,
`worker.decisions`).

- **Who asked** is the IAM role session name of the role this runs as. Outside local it must be an
  assumed role, as the operator's is; locally it is `local`. The vault log can't be deleted, so it
  must name a role session, never a person's username or email: what an ECS operator task's session
  name is still has to be checked (08 §11).
- **What** a release or an undo acts on is one delete, named by its own ID: a device's `action_id`
  (as the `delete.held` alert names it), or a `delete_entry` command's ID.
- **Why** is a closed list (`DecisionReason`), never free text.

`record_decision` writes the decision and a vault-log entry naming the operator, the delete and the
decision; the operator's login can't read the vault's tables, so the worker's own `release` or
`undo` entry names the vault and the key.
"""

import logging

from django.conf import settings
from django.core.management.base import CommandError
from django.db import transaction

from identity_vault import aws, ids, logs
from identity_vault.core.models import DecisionKind, LogEvent, OperatorDecision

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


def record_decision(kind: str, *, delete_id: str | None = None, reason: str | None = None) -> OperatorDecision:
    """Record a decision for the worker: a drain, or a release or undo of the delete `delete_id`."""
    action_id, command_id = _delete_ids(delete_id) if delete_id is not None else (None, None)
    operator = operator_name()
    with transaction.atomic():
        decision = OperatorDecision.objects.create(
            kind=kind,
            requested_by=operator,
            delete_action_id=action_id,
            delete_command_id=command_id,
            reason=reason,
        )
        LogEvent.objects.create(
            kind=LogEvent.Kind.DRAIN if kind == DecisionKind.DRAIN_INBOX_DLQ else LogEvent.Kind.DECISION,
            actor_kind=LogEvent.ActorKind.OPERATOR,
            actor_ref=operator,
            action_id=action_id,
            command_id=command_id,
            reason=reason or "inbox_dlq",
            decision_id=decision.decision_id,
        )
    log.info("decision.recorded", extra={"decision_id": str(decision.decision_id), "check": kind})
    return decision


def _delete_ids(delete_id: str) -> tuple[str | None, str | None]:
    """A delete's ID as a device's action ID or a command's ID."""
    if ids.matches(ids.COMPOSITE_ID, delete_id):
        return delete_id, None
    if ids.matches(ids.UUID4, delete_id):
        return None, delete_id
    raise CommandError("name the delete by its action ID, or its delete_entry command's ID")

"""Asks the worker to undo a delete (04 V1d; D36, D47, D53).

    manage.py vault_undo_delete <action_id or command_id> --reason {mistaken_delete,malicious_delete,other}

Run as the operator role, with the operator's database login (08 §5.1; `core.operators`). It names
one delete: a device's action ID, or a `delete_entry` command's ID. On its next pass the worker
undoes it if it is within its window: until its purge time, 72 hours after it took effect; or, if it
is held, at any age before its release. A held delete is answered `ok` first. The entry matches
again, and PersonalID is told with `entry_reinstated`, only once none of its deletes is left
standing. The outcome is in the worker's `decision.carried_out` log line: `undone`,
`still_deleted`, `window_closed`, `purged`, `enrolment_discarded` or `not_deleted`.
"""

from django.core.management.base import BaseCommand

from identity_vault.core.models import DecisionKind, DecisionReason
from identity_vault.core.operators import record_decision

REASONS = [DecisionReason.MISTAKEN_DELETE, DecisionReason.MALICIOUS_DELETE, DecisionReason.OTHER]


class Command(BaseCommand):
    help = "Ask the worker to undo a delete, named by its action ID or delete_entry command's ID."

    def add_arguments(self, parser):
        parser.add_argument("delete_id", help="The delete's action ID, or its delete_entry command's ID.")
        parser.add_argument("--reason", required=True, choices=REASONS, help="Why. It is logged.")

    def handle(self, *args, delete_id: str, reason: str, **options):
        record_decision(DecisionKind.UNDO_DELETE, delete_id=delete_id, reason=reason)

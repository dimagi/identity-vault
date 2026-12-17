"""Asks the worker to release a delete held by the delete rate limit (04 V1d; D36, D53).

    manage.py vault_release_held <action_id> --reason {reviewed,other}

Run as the operator role, with the operator's database login (08 §5.1; `core.operators`), after
reviewing the hold: the `delete.held` alert names the delete's action ID. On its next pass the
worker answers the delete `ok`, as of when it took effect, and lets it join the purge: 72 hours from
the delete, or at once if that has passed, so its entry can no longer be undone after that. The
outcome is in the worker's `decision.carried_out` log line: `released`, or `not_held`.
"""

from django.core.management.base import BaseCommand, CommandError

from identity_vault import ids
from identity_vault.core.models import DecisionKind, DecisionReason
from identity_vault.core.operators import record_decision

REASONS = [DecisionReason.REVIEWED, DecisionReason.OTHER]


class Command(BaseCommand):
    help = "Ask the worker to release a held delete, named by its action ID."

    def add_arguments(self, parser):
        parser.add_argument("action_id", help="The held delete's action ID, as the delete.held alert names it.")
        parser.add_argument("--reason", required=True, choices=REASONS, help="Why. It is logged.")

    def handle(self, *args, action_id: str, reason: str, **options):
        if not ids.matches(ids.COMPOSITE_ID, action_id):
            raise CommandError("name the held delete by its action ID: only a device's delete is ever held")
        record_decision(DecisionKind.RELEASE_HELD_DELETE, delete_id=action_id, reason=reason)

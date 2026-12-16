"""Creates a vault's transport and at-rest keys, or confirms the ones it has (V1b; D47).

    manage.py vault_create_keys <vault_id>

The same code PersonalID's `create_vault` command runs (`core.vault_keys`), for local development
and for checking a provider by hand. It publishes nothing: the outbox's `transport_key_published`
names the command that caused it (07 §6.3), so publishing waits for that command (V1c). It logs
`vault_keys.created` or `vault_keys.existing` with the key ID and the public key's SHA-256.

With the kms provider it must run as the worker role, the only one that may create vault keys.
"""

import logging

from django.core.management.base import BaseCommand, CommandError

from identity_vault import ids, logs
from identity_vault.core.vault_keys import create_vault_keys

log = logging.getLogger("identity_vault.vault_keys")
logs.register_events("vault_keys.refused")

EXIT_REFUSED = 2


class Command(BaseCommand):
    help = "Create a vault's keys, or confirm the ones it has. Idempotent per vault."

    def add_arguments(self, parser):
        parser.add_argument("vault_id")

    def handle(self, *args, vault_id: str, **options):
        if not ids.matches(ids.VAULT_ID, vault_id):
            log.error("vault_keys.refused", extra={"problem": "invalid"})
            raise CommandError("invalid vault id", returncode=EXIT_REFUSED)
        create_vault_keys(vault_id)

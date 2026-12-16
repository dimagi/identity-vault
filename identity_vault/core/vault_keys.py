"""Creating a vault's keys, once per vault (V1b; D47; 07 §6.2's `create_vault`).

`create_vault_keys` is the key work of PersonalID's `create_vault` command, and what
`manage.py vault_create_keys` runs by hand. `publish_transport_key` is the command's first reply: it
creates or finds the keys, then publishes the transport key on the outbox. The action worker (V1c)
reads the command from the inbox, runs that, and replies with `command_result`.
It creates the vault's row and its first transport and at-rest keys, or, for a vault that has keys,
returns its current transport key. Repeating it, for whatever reason, creates nothing new and returns
the same public key (D47).

Two processes creating one vault's keys are serialised by a lock on the vault's row, held while the
provider creates the keys, so the second finds the first's records. The provider's own creation is
idempotent too (`keys.kms`), which covers a process that dies after creating a key but before
recording it.

A repeat checks the records against the key service, so that a restored database, or an alias moved
to another key (08 §5.2), fails as `KeyRecordMismatch` instead of publishing a key the vault can't
use. The checks:
- each current key is still the one recorded (`key_reference`);
- the transport key still has the public half that was published.
"""

import hashlib
import logging
from dataclasses import dataclass
from datetime import UTC, datetime

from django.db import transaction

from identity_vault import ids, logs, outbox
from identity_vault.core.models import KeyRecord, Vault
from identity_vault.keys import InvalidKeyInput, KeyProvider, get_provider, parse_kid

log = logging.getLogger("identity_vault.vault_keys")
logs.register_events("vault_keys.created", "vault_keys.existing")


class VaultNotActive(Exception):
    """The vault has been removed (V1e): it gets no new keys."""

    def __init__(self) -> None:
        super().__init__("vault not active")


class KeyRecordMismatch(Exception):
    """The vault's key records and its key service disagree: a record is missing, or a key behind an
    alias, or its public half, isn't the one recorded. Not retryable: someone has to look."""

    def __init__(self) -> None:
        super().__init__("key records and key service disagree")


@dataclass(frozen=True)
class TransportKey:
    """A vault's current transport key, as 07 §6.3's `transport_key_published` carries it."""

    vault_id: str
    kid: str
    public_key: bytes  # SubjectPublicKeyInfo DER

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()


def create_vault_keys(vault_id: str, provider: KeyProvider | None = None) -> TransportKey:
    if not ids.matches(ids.VAULT_ID, vault_id):
        raise InvalidKeyInput("invalid vault id")
    provider = provider if provider is not None else get_provider()
    with transaction.atomic():
        Vault.objects.get_or_create(vault_id=vault_id)
        vault = Vault.objects.select_for_update().get(vault_id=vault_id)
        if vault.state != Vault.State.ACTIVE:
            raise VaultNotActive()
        current = {record.kind: record for record in vault.key_records.filter(retired_at__isnull=True)}
        if current:
            transport = _check_records(provider, current)
            created = False
        else:
            transport = _create(provider, vault)
            created = True
    key = TransportKey(vault_id=vault_id, kid=transport.kid, public_key=bytes(transport.public_key))
    log.info(
        "vault_keys.created" if created else "vault_keys.existing",
        extra={"vault_id": vault_id, "kid": key.kid, "public_key_sha256": key.sha256},
    )
    return key


def publish_transport_key(
    vault_id: str, command_id: str, provider: KeyProvider | None = None, queue: outbox.Outbox | None = None
) -> TransportKey:
    """`create_vault`'s key work and first reply: create or find the vault's keys, then publish the
    current transport key, naming the command. Repeating it publishes the same key again (D47).

    Sent after `create_vault_keys` has committed. A caller inside a transaction of its own must send
    only after that commits too (04 V1c)."""
    if not ids.matches(ids.UUID4, command_id):
        raise outbox.InvalidMessage()
    key = create_vault_keys(vault_id, provider)
    message = outbox.transport_key_published(key.vault_id, key.kid, key.public_key, command_id, datetime.now(UTC))
    (queue or outbox.Outbox()).send(message)
    return key


def current_key(vault_id: str, kind: KeyRecord.Kind) -> KeyRecord:
    """The vault's current key of `kind`: the one with no `retired_at`."""
    return KeyRecord.objects.get(vault_id=vault_id, kind=kind, retired_at__isnull=True)


def _create(provider: KeyProvider, vault: Vault) -> KeyRecord:
    key_ids = provider.create_vault_keys(vault.vault_id)
    transport = _record(provider, vault, key_ids.transport, provider.transport_public_key(key_ids.transport))
    _record(provider, vault, key_ids.at_rest, None)
    return transport


def _check_records(provider: KeyProvider, current: dict[str, KeyRecord]) -> KeyRecord:
    """The current transport key's record, once every current record matches the key service."""
    if set(current) != set(KeyRecord.Kind.values):
        raise KeyRecordMismatch()
    for record in current.values():
        if provider.key_reference(record.kid) != record.key_reference:
            raise KeyRecordMismatch()
    transport = current[KeyRecord.Kind.TRANSPORT]
    if provider.transport_public_key(transport.kid) != bytes(transport.public_key):
        raise KeyRecordMismatch()
    return transport


def _record(provider: KeyProvider, vault: Vault, kid: str, public_key: bytes | None) -> KeyRecord:
    parsed = parse_kid(kid)
    return KeyRecord.objects.create(
        vault=vault,
        kid=kid,
        kind=parsed.kind.value,
        number=parsed.number,
        public_key=public_key,
        key_reference=provider.key_reference(kid),
    )

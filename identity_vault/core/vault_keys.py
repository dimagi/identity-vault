"""Creating a vault's keys, once per vault (V1b; D47; 07 §6.2's `create_vault`).

`create_vault_keys` is the key work of PersonalID's `create_vault` command, and what
`manage.py vault_create_keys` runs by hand. `transport_key_message` builds the command's first reply,
`transport_key_published`; the action worker (V1c) queues it in its own transaction, to go out after
the commit. `rotate_transport_key` retires a key and creates the next (07 §6.2; D35; D51; D52).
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
from datetime import datetime, timedelta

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


def create_vault_keys(
    vault_id: str, provider: KeyProvider | None = None, *, now: datetime | None = None
) -> TransportKey:
    """The vault's current transport key, creating the vault and its keys first if it has none. A new
    vault's `created_at` is `now`, the caller's clock, which the new-vault cap counts by (D51)."""
    if not ids.matches(ids.VAULT_ID, vault_id):
        raise InvalidKeyInput("invalid vault id")
    provider = provider if provider is not None else get_provider()
    with transaction.atomic():
        Vault.objects.get_or_create(vault_id=vault_id, defaults={"created_at": now} if now is not None else {})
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


def transport_key_message(key: TransportKey, command_id: str, published_at: datetime) -> dict:
    """07 §6.3's `transport_key_published` for `key`, naming the command that caused it."""
    if not ids.matches(ids.UUID4, command_id):
        raise outbox.InvalidMessage()
    return outbox.transport_key_published(key.vault_id, key.kid, key.public_key, command_id, published_at)


class TransportKeyUnknown(Exception):
    """The vault has no transport key by that key ID."""

    def __init__(self) -> None:
        super().__init__("no such transport key")


class RotationLimited(Exception):
    """The vault has rotated a transport key in the last `ROTATION_WINDOW` already (D51)."""

    def __init__(self) -> None:
        super().__init__("a key was rotated recently")


# A vault may rotate one transport key per rolling 24 hours: each creates a KMS key (D51).
ROTATION_WINDOW = timedelta(hours=24)


def rotate_transport_key(
    vault_id: str, kid: str, retired_at: datetime, provider: KeyProvider | None = None, *, now: datetime
) -> tuple[KeyRecord, TransportKey]:
    """Rotate the transport key `kid`: retire it as of `retired_at`, on PersonalID's clock, and create
    its successor `t<n+1>` (07 §6.2; D35; D52). The vault then refuses envelopes under `kid` that PersonalID
    received at or after `retired_at`. Repeating it creates nothing and returns the same successor.

    Raises `Vault.DoesNotExist`; `VaultNotActive` for a removed vault; `TransportKeyUnknown` for a key
    ID that isn't one of the vault's transport keys; and `RotationLimited` when the vault created a
    successor in the last 24 hours (D51)."""
    provider = provider if provider is not None else get_provider()
    with transaction.atomic():
        vault = Vault.objects.select_for_update().get(vault_id=vault_id)
        if vault.state != Vault.State.ACTIVE:
            raise VaultNotActive()
        retired = vault.key_records.filter(kid=kid, kind=KeyRecord.Kind.TRANSPORT).first()
        if retired is None:
            raise TransportKeyUnknown()
        successor_kid = f"{vault_id}:{KeyRecord.Kind.TRANSPORT}{retired.number + 1}"
        successor = vault.key_records.filter(kid=successor_kid).first()
        created = successor is None
        if created:
            recent = vault.key_records.filter(
                kind=KeyRecord.Kind.TRANSPORT, number__gt=1, created_at__gt=now - ROTATION_WINDOW
            )
            if recent.exists():
                raise RotationLimited()
            if retired.retired_at is None:
                retired.retired_at = retired_at
                retired.save(update_fields=["retired_at"])
            provider.create_key(successor_kid)
            successor = _record(provider, vault, successor_kid, provider.transport_public_key(successor_kid), now)
    key = TransportKey(vault_id=vault_id, kid=successor.kid, public_key=bytes(successor.public_key))
    event = "vault_keys.created" if created else "vault_keys.existing"
    log.info(event, extra={"vault_id": vault_id, "kid": key.kid, "public_key_sha256": key.sha256})
    return retired, key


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


def _record(
    provider: KeyProvider, vault: Vault, kid: str, public_key: bytes | None, now: datetime | None = None
) -> KeyRecord:
    parsed = parse_kid(kid)
    return KeyRecord.objects.create(
        vault=vault,
        kid=kid,
        kind=parsed.kind.value,
        number=parsed.number,
        public_key=public_key,
        key_reference=provider.key_reference(kid),
        **({"created_at": now} if now is not None else {}),
    )

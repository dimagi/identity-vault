"""The vault's data model, as V1a started it and V1b extended it. Later units extend it further:

- the action worker's inbox table (V1c);
- the delete rate limit's hold state (V1d);
- the registered models (V2).

What is fixed here is the shape every later unit relies on:

- a `Vault` is one data container, keyed by `vault_id` (05 §1.1; D19);
- a `KeyRecord` is one of a vault's keys, by its key ID (05 §1.1, §5): the transport key's public
  half as published, and when it was retired. The key itself stays with the key provider (V1b);
- an `Entry` is one enrolment, or a pre-tombstone, keyed by the full vault key (D32). Its template set
  is encrypted under its own data key, and its row carries that key wrapped by the at-rest key (05 §5);
- a `LogEvent` is the vault log (R8): append-only, holding no biometric data. It is written in the
  same transaction as the change it records, and a later unit (V1c/V1d) ships each row to the
  object-locked bucket and sets `shipped_at`, so a log write can never be lost while its change
  commits (08 §8).

Invariants are database constraints, not Django validators: formats come from `ids.py`, and choices
are checked in the database too, so a value the code doesn't know can't slip past the constraints
keyed on it. One isn't: that an entry's at-rest key belongs to the entry's own vault, which a
constraint can't see across the two tables. `keys.entries` refuses another vault's key, and the
key's encryption context would refuse it anyway.
"""

import uuid

from django.db import models
from django.db.models import F, Q, Value
from django.db.models.functions import Cast, Concat, Now
from django.utils import timezone

from identity_vault import ids
from identity_vault.keys import KeyKind


def _format(field: str, pattern: str, nullable: bool = True) -> Q:
    check = Q(**{f"{field}__regex": ids.db_pattern(pattern)})
    return Q(**{f"{field}__isnull": True}) | check if nullable else check


def _one_of(field: str, choices: type[models.TextChoices], nullable: bool = False) -> Q:
    check = Q(**{f"{field}__in": choices.values})
    return Q(**{f"{field}__isnull": True}) | check if nullable else check


def _all_null(*fields: str) -> Q:
    return Q(**{f"{field}__isnull": True for field in fields})


def _none_null(*fields: str) -> Q:
    return Q(**{f"{field}__isnull": False for field in fields})


class VaultState(models.TextChoices):
    ACTIVE = "active"
    REMOVED = "removed"


class Vault(models.Model):
    State = VaultState

    vault_id = models.CharField(max_length=30, unique=True)
    state = models.CharField(max_length=10, choices=VaultState.choices, default=VaultState.ACTIVE)
    created_at = models.DateTimeField(default=timezone.now)
    removed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="vault_id_format", condition=_format("vault_id", ids.VAULT_ID, nullable=False)
            ),
            models.CheckConstraint(name="vault_state_known", condition=_one_of("state", VaultState)),
            models.CheckConstraint(
                name="vault_removed_at_iff_removed",
                condition=(~Q(state=VaultState.REMOVED) | Q(removed_at__isnull=False))
                & (~Q(state=VaultState.ACTIVE) | Q(removed_at__isnull=True)),
            ),
        ]

    def __str__(self) -> str:
        return self.vault_id


class KeyRecordKind(models.TextChoices):
    # The database's copy of `keys.KeyKind`, whose values it takes (tests check they agree).
    TRANSPORT = KeyKind.TRANSPORT.value, "transport"
    AT_REST = KeyKind.AT_REST.value, "at rest"


class KeyRecord(models.Model):
    """One of a vault's keys, by its key ID: `<vault_id>:t<n>` or `<vault_id>:r<n>` (05 §1.1).

    The key itself is the provider's (a KMS key named by alias, or a local file); this row is the
    vault's record of it:
    - a transport key's row holds its public half as published, so "create vault keys" repeated
      publishes the same bytes (D47);
    - `key_reference` is the provider's own name for the key (its ARN in KMS, none locally), so the
      vault notices if its alias later names a different key (08 §5.2).

    Each vault has one current key of each kind, the one with no `retired_at`; retiring a transport
    key after a compromise (07 §6.2) sets `retired_at`, on PersonalID's clock, and adds `t<n+1>`.
    """

    Kind = KeyRecordKind

    # Keyed by `vault_id`, so the database can check that a key ID names its own vault.
    vault = models.ForeignKey(
        Vault, on_delete=models.PROTECT, to_field="vault_id", db_column="vault_id", related_name="key_records"
    )
    kid = models.CharField(max_length=40, unique=True)
    kind = models.CharField(max_length=1, choices=KeyRecordKind.choices)
    number = models.PositiveIntegerField()
    public_key = models.BinaryField(null=True)
    key_reference = models.CharField(max_length=256, null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(name="key_record_kid_format", condition=_format("kid", ids.KID, nullable=False)),
            models.CheckConstraint(name="key_record_kind_known", condition=_one_of("kind", KeyRecordKind)),
            models.CheckConstraint(
                name="key_record_kid_parts",
                condition=Q(
                    kid=Concat(F("vault_id"), Value(":"), F("kind"), Cast("number", output_field=models.CharField()))
                ),
            ),
            models.CheckConstraint(
                name="key_record_public_key_iff_transport",
                condition=(Q(kind=KeyRecordKind.TRANSPORT) & Q(public_key__isnull=False))
                | (Q(kind=KeyRecordKind.AT_REST) & Q(public_key__isnull=True)),
            ),
            models.UniqueConstraint(
                fields=["vault", "kind"],
                condition=Q(retired_at__isnull=True),
                name="key_record_one_current_per_kind",
            ),
        ]

    def __str__(self) -> str:
        return self.kid


class EntryStatus(models.TextChoices):
    ACTIVE = "active"
    WITHDRAWN = "withdrawn"
    PRE_TOMBSTONE = "pre_tombstone"


class Hand(models.TextChoices):
    LEFT = "left"
    RIGHT = "right"


class Modality(models.TextChoices):
    PALM = "palm"


# What an enrolment brings, and what a pre-tombstone never has.
_ENROLMENT_FIELDS = (
    "consent_ref",
    "enrolled_by_uaid",
    "enrol_action_id",
    "modality",
    "model_sha256",
    "hand",
    "strategy",
)
_KEY_MATERIAL = ("at_rest_key", "wrapped_data_key", "nonce", "ciphertext")
_WITHDRAWAL_FIELDS = ("withdrawn_at", "purge_after", "purged_at")


class Entry(models.Model):
    """One vault key's state. Only `active` entries are matched.

    - `active`: an enrolment with its encrypted template set.
    - `withdrawn`: deleted. It left matching at once; its key material is purged once `purge_after`
      passes (72 hours, D36), and `purged_at` records that. It keeps its enrolment's metadata.
    - `pre_tombstone`: a delete that arrived before its enrolment (D33). It has no key material and
      no enrolment, and a later enrolment for the key is discarded.
    """

    Status = EntryStatus
    Hand = Hand
    Modality = Modality

    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="entries")
    vault_key = models.CharField(max_length=64)
    status = models.CharField(max_length=16, choices=EntryStatus.choices)
    # An enrolment's case, or the case named by the delete that pre-tombstoned the key. A
    # pre-tombstone left by an admin delete has none, since admin deletes name no case (D47).
    case_id = models.CharField(max_length=64, null=True, blank=True)
    consent_ref = models.CharField(max_length=64, null=True, blank=True)
    enrolled_by_uaid = models.CharField(max_length=10, null=True, blank=True)
    enrol_action_id = models.CharField(max_length=64, null=True, blank=True)
    # The record's main type (05 §3; D48); the matcher registry is keyed by it.
    modality = models.CharField(max_length=16, choices=Modality.choices, null=True, blank=True)
    model_sha256 = models.CharField(max_length=64, null=True, blank=True)
    hand = models.CharField(max_length=5, choices=Hand.choices, null=True, blank=True)
    strategy = models.CharField(max_length=64, null=True, blank=True)
    # The template set: AES-256-GCM under the entry's data key, with the vault key's ASCII bytes as
    # additional data (05 §5; `keys.entries`). The data key is stored only wrapped by the at-rest key
    # named here, under the encryption context {vault_id, vault_key}.
    at_rest_key = models.ForeignKey(
        KeyRecord,
        on_delete=models.PROTECT,
        to_field="kid",
        db_column="at_rest_kid",
        null=True,
        blank=True,
        related_name="+",
    )
    wrapped_data_key = models.BinaryField(null=True)
    nonce = models.BinaryField(null=True)
    ciphertext = models.BinaryField(null=True)
    created_at = models.DateTimeField(default=timezone.now)
    withdrawn_at = models.DateTimeField(null=True, blank=True)
    purge_after = models.DateTimeField(null=True, blank=True)
    purged_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vault", "vault_key"], name="entry_unique_vault_key"),
            models.CheckConstraint(
                name="entry_formats",
                condition=_format("vault_key", ids.COMPOSITE_ID, nullable=False)
                & _format("enrol_action_id", ids.COMPOSITE_ID)
                & _format("enrolled_by_uaid", ids.UAID)
                & _format("model_sha256", ids.SHA256_HEX),
            ),
            models.CheckConstraint(
                name="entry_choices_known",
                condition=_one_of("status", EntryStatus)
                & _one_of("hand", Hand, nullable=True)
                & _one_of("modality", Modality, nullable=True),
            ),
            # Key material is all present or all gone: a purge removes it together.
            models.CheckConstraint(
                name="entry_key_material_together",
                condition=_all_null(*_KEY_MATERIAL) | _none_null(*_KEY_MATERIAL),
            ),
            models.CheckConstraint(
                name="entry_active_shape",
                condition=~Q(status=EntryStatus.ACTIVE)
                | (_none_null("case_id", *_ENROLMENT_FIELDS, *_KEY_MATERIAL) & _all_null(*_WITHDRAWAL_FIELDS)),
            ),
            models.CheckConstraint(
                name="entry_withdrawn_shape",
                condition=~Q(status=EntryStatus.WITHDRAWN)
                | _none_null("case_id", *_ENROLMENT_FIELDS, "withdrawn_at", "purge_after"),
            ),
            models.CheckConstraint(
                name="entry_pre_tombstone_shape",
                condition=~Q(status=EntryStatus.PRE_TOMBSTONE)
                | _all_null(*_ENROLMENT_FIELDS, *_KEY_MATERIAL, *_WITHDRAWAL_FIELDS),
            ),
            models.CheckConstraint(
                name="entry_purged_shape",
                condition=Q(purged_at__isnull=True) | (Q(status=EntryStatus.WITHDRAWN) & _all_null(*_KEY_MATERIAL)),
            ),
        ]
        indexes = [models.Index(fields=["status", "purge_after"], name="entry_purge_due")]

    def __str__(self) -> str:
        return self.vault_key


class AppendOnlyViolation(TypeError):
    """An attempt to change or remove a vault-log row through Django."""

    def __init__(self) -> None:
        super().__init__("the vault log is append-only")


class LogEventQuerySet(models.QuerySet):
    def delete(self):
        raise AppendOnlyViolation()

    def update(self, **kwargs):
        if set(kwargs) != {"shipped_at"}:
            raise AppendOnlyViolation()
        return super().update(**kwargs)


class LogKind(models.TextChoices):
    ACTION = "action"
    COMMAND = "command"
    FLAG = "flag"
    PRE_TOMBSTONE = "pre_tombstone"
    WITHDRAW = "withdraw"
    HOLD = "hold"
    RELEASE = "release"
    UNDO = "undo"
    PURGE = "purge"
    VAULT_REMOVED = "vault_removed"


class ActorKind(models.TextChoices):
    UAID = "uaid"
    PERSONALID_ADMIN = "personalid_admin"
    IDENTITY_CLIENT = "identity_client"
    OPERATOR = "operator"
    SYSTEM = "system"


class ActionType(models.TextChoices):
    ENROLL = "enroll"
    VERIFY = "verify"
    DELETE = "delete"


class LogEvent(models.Model):
    """One vault-log record (R8): who, what, when and why, with no biometric data.

    - `actor_ref` holds the actor's identifier for its kind, and never a name, username or phone
      number (08 §7), since this log can't be deleted: a `uaid`, a PersonalID primary key, an
      `IdentityClient` ID, an operator's IAM role session name, or `system`.
    - `kind` says what happened. For `action`, `action_type` says which action and `action_id` names
      it; a `command` names its `command_id`, and a `flag` its `flag_id`.

    Append-only. Django refuses updates and deletes here (`AppendOnlyViolation`). Triggers
    (migration 0002) refuse them in the database for every login but the table's owner. They also
    stamp `occurred_at` with the database's clock and clear `shipped_at` on insert, and allow
    `shipped_at` to be set once. The worker's login must not own this table (04 I1a), since an owner
    can drop the triggers. Set `shipped_at` only with `LogEvent.objects.filter(pk=...).update(...)`.
    """

    Kind = LogKind
    ActorKind = ActorKind
    ActionType = ActionType

    event_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    occurred_at = models.DateTimeField(db_default=Now(), editable=False)
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, null=True, related_name="log_events")
    kind = models.CharField(max_length=16, choices=LogKind.choices)
    action_type = models.CharField(max_length=8, choices=ActionType.choices, null=True, blank=True)
    actor_kind = models.CharField(max_length=20, choices=ActorKind.choices)
    actor_ref = models.CharField(max_length=128)
    action_id = models.CharField(max_length=64, null=True, blank=True)
    command_id = models.UUIDField(null=True, blank=True)
    flag_id = models.UUIDField(null=True, blank=True)
    vault_key = models.CharField(max_length=64, null=True, blank=True)
    case_id = models.CharField(max_length=64, null=True, blank=True)
    code = models.CharField(max_length=40, null=True, blank=True)
    reason = models.CharField(max_length=32, null=True, blank=True)
    shipped_at = models.DateTimeField(null=True, blank=True)

    objects = LogEventQuerySet.as_manager()

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="log_event_formats",
                condition=_format("action_id", ids.COMPOSITE_ID) & _format("vault_key", ids.COMPOSITE_ID),
            ),
            models.CheckConstraint(
                name="log_event_choices_known",
                condition=_one_of("kind", LogKind)
                & _one_of("actor_kind", ActorKind)
                & _one_of("action_type", ActionType, nullable=True),
            ),
            models.CheckConstraint(
                name="log_event_kind_shape",
                condition=(~Q(kind=LogKind.ACTION) | _none_null("action_id", "action_type"))
                & (~Q(kind=LogKind.COMMAND) | _none_null("command_id"))
                & (~Q(kind=LogKind.FLAG) | _none_null("flag_id")),
            ),
        ]
        indexes = [models.Index(fields=["shipped_at", "occurred_at"], name="log_event_unshipped")]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AppendOnlyViolation()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyViolation()

    def __str__(self) -> str:
        return str(self.event_id)

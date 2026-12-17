"""The vault's data model, as V1a started it and V1b, V1c and V1d extended it. V2 extends it further,
writing the registered models.

What is fixed here is the shape every later unit relies on:

- a `Vault` is one data container, keyed by `vault_id` (05 §1.1; D19);
- a `KeyRecord` is one of a vault's keys, by its key ID (05 §1.1, §5): the transport key's public
  half as published, and when it was retired. The key itself stays with the key provider (V1b);
- an `Entry` is one enrolment, or a pre-tombstone, keyed by the full vault key (D32). Its template set
  is encrypted under its own data key, and its row carries that key wrapped by the at-rest key (05 §5);
- a `LogEvent` is the vault log (R8): append-only, holding no biometric data. It is written in the
  same transaction as the change it records, and the worker copies each row to the log's bucket and
  sets `shipped_at` (`worker.shipping`), so a log write can never be lost while its change commits
  (08 §8);
- the action worker's tables (V1c): the inbox (`InboxAction`, `InboxCommand`), where each message
  PersonalID sends is kept by its ID and processed once (D47); the flag notices PersonalID forwards
  (`FlagNotice`); each vault's Applications and their ID schemes (`Application`); and the models a
  vault scores with (`RegisteredModel`, written by V2's `register_model`);
- a `Deletion` is one delete that took effect, from a device or an admin (V1d): what the delete rate
  limit counts, where a held delete waits for an operator, and what an undo names;
- an `OutgoingMessage` is a message for PersonalID, written in the same transaction as the change it
  reports and deleted once the outbox has taken it, so a result is never lost to a failed send;
- an `OperatorDecision` is something an operator asked the worker to do, such as drain the inbox's
  dead-letter queue (08 §5.1, §5.3). Only the operator's database login may write it; the worker only
  reads it, and records carrying it out in a `DecisionRun` of its own (04 I1a grants).

Invariants are database constraints, not Django validators: formats come from `ids.py`, and choices
are checked in the database too, so a value the code doesn't know can't slip past the constraints
keyed on it. One isn't: that an entry's at-rest key belongs to the entry's own vault, which a
constraint can't see across the two tables. `keys.entries` refuses another vault's key, and the
key's encryption context would refuse it anyway.
"""

import uuid

from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.db.models import F, Func, Q, Value
from django.db.models.functions import Cast, Concat, Length, Now, Replace
from django.db.models.lookups import Exact, Regex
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
      passes, 72 hours after its earliest standing delete that isn't held (D36), and `purged_at`
      records that. It keeps its enrolment's metadata. An entry whose only standing deletes are held
      by the delete rate limit has no `purge_after` (`worker.deletes`).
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
    # A pre-tombstone's delete: when it was processed, and its action ID if a device sent it.
    deleted_at = models.DateTimeField(null=True, blank=True)
    delete_action_id = models.CharField(max_length=64, null=True, blank=True)
    # When a pre-tombstone discarded an enrolment for its key, which an undo can't bring back (V1d).
    discarded_enrolment_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vault", "vault_key"], name="entry_unique_vault_key"),
            models.CheckConstraint(
                name="entry_formats",
                condition=_format("vault_key", ids.COMPOSITE_ID, nullable=False)
                & _format("enrol_action_id", ids.COMPOSITE_ID)
                & _format("delete_action_id", ids.COMPOSITE_ID)
                & _format("enrolled_by_uaid", ids.UAID)
                & _format("model_sha256", ids.SHA256_HEX)
                & _format("case_id", ids.CASE_ID),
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
                | (
                    _none_null("case_id", *_ENROLMENT_FIELDS, *_KEY_MATERIAL)
                    & _all_null(*_WITHDRAWAL_FIELDS, "deleted_at", "delete_action_id", "discarded_enrolment_at")
                ),
            ),
            models.CheckConstraint(
                name="entry_withdrawn_shape",
                condition=~Q(status=EntryStatus.WITHDRAWN)
                | (_none_null("case_id", *_ENROLMENT_FIELDS, "withdrawn_at") & Q(discarded_enrolment_at__isnull=True)),
            ),
            models.CheckConstraint(
                name="entry_pre_tombstone_shape",
                condition=~Q(status=EntryStatus.PRE_TOMBSTONE)
                | (_all_null(*_ENROLMENT_FIELDS, *_KEY_MATERIAL, *_WITHDRAWAL_FIELDS) & _none_null("deleted_at")),
            ),
            # A held delete has no purge time, so it can't have been purged.
            models.CheckConstraint(
                name="entry_purged_shape",
                condition=Q(purged_at__isnull=True)
                | (Q(status=EntryStatus.WITHDRAWN) & _all_null(*_KEY_MATERIAL) & _none_null("purge_after")),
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
    DRAIN = "drain"
    DECISION = "decision"  # an operator asking for a release or an undo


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
    - `kind` says what happened. An `action` names its envelope's digest, `envelope_sha256`, and also
      its `action_type`, `action_id` and `vault_key` once the vault has checked them: an ID that hasn't
      passed the ID loop could be any text, and this log can't be deleted. A `command` names its
      `command_id`, and a `flag` its `flag_id`. An operator's `decision`, and the `release` or `undo`
      the worker carries out for it, name the decision's `decision_id`.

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
    envelope_sha256 = models.CharField(max_length=64, null=True, blank=True)
    case_id = models.CharField(max_length=64, null=True, blank=True)
    code = models.CharField(max_length=40, null=True, blank=True)
    reason = models.CharField(max_length=32, null=True, blank=True)
    decision_id = models.UUIDField(null=True, blank=True)
    shipped_at = models.DateTimeField(null=True, blank=True)

    objects = LogEventQuerySet.as_manager()

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="log_event_formats",
                condition=_format("action_id", ids.COMPOSITE_ID)
                & _format("vault_key", ids.COMPOSITE_ID)
                & _format("envelope_sha256", ids.SHA256_HEX)
                & _format("case_id", ids.CASE_ID)
                & _format("code", ids.CODE),
            ),
            models.CheckConstraint(
                name="log_event_choices_known",
                condition=_one_of("kind", LogKind)
                & _one_of("actor_kind", ActorKind)
                & _one_of("action_type", ActionType, nullable=True),
            ),
            models.CheckConstraint(
                name="log_event_kind_shape",
                condition=(~Q(kind=LogKind.ACTION) | _none_null("envelope_sha256"))
                & (~Q(kind=LogKind.COMMAND) | _none_null("command_id"))
                & (~Q(kind=LogKind.FLAG) | _none_null("flag_id"))
                & (~Q(kind__in=[LogKind.DECISION, LogKind.RELEASE, LogKind.UNDO]) | _none_null("decision_id")),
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


_JOINED_SCHEMES = Func(F("id_schemes"), Value(","), function="array_to_string", output_field=models.TextField())


class Application(models.Model):
    """One of a vault's Applications, as PersonalID's `create_vault` and `register_application`
    commands name it, with the ID schemes its IDs may use (07 §6.2, §6.5). An action whose header names
    an Application its decrypting vault doesn't have is `APPLICATION_MISMATCH` (04 V1c)."""

    application_id = models.CharField(max_length=30, unique=True)
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="applications")
    id_schemes = ArrayField(models.CharField(max_length=12))
    # The issuing command's `issued_at`: a later command's schemes replace an earlier one's, never the
    # reverse, since the inbox doesn't keep order.
    schemes_issued_at = models.DateTimeField()
    created_by_command_id = models.UUIDField()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="application_id_format", condition=_format("application_id", ids.APPLICATION_ID, nullable=False)
            ),
            # Joined with commas, the schemes are each a scheme token; and there is one comma fewer than
            # there are schemes, so no single element can hold a comma-separated list.
            models.CheckConstraint(
                name="application_id_schemes_format",
                condition=Q(Regex(_JOINED_SCHEMES, Value(f"^{ids.SCHEME}(,{ids.SCHEME})*$")))
                & Q(
                    Exact(
                        Func(F("id_schemes"), function="cardinality", output_field=models.IntegerField()),
                        Length(_JOINED_SCHEMES) - Length(Replace(_JOINED_SCHEMES, Value(","), Value(""))) + 1,
                    )
                ),
            ),
        ]

    def __str__(self) -> str:
        return self.application_id


class RegisteredModel(models.Model):
    """A model a vault scores with, by `model_sha256` (05 §8). V2's `register_model` writes it; V1c reads
    its embedding size, to check a record, and its default threshold, to decide a verify."""

    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="models")
    model_sha256 = models.CharField(max_length=64)
    default_threshold = models.FloatField()
    embedding_dim = models.PositiveIntegerField()
    # The exact `palm_model.json` text, as registered.
    model_config = models.TextField()
    registered_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vault", "model_sha256"], name="registered_model_once_per_vault"),
            models.CheckConstraint(
                name="registered_model_values",
                condition=_format("model_sha256", ids.SHA256_HEX, nullable=False)
                & Q(default_threshold__gte=-1, default_threshold__lte=1)
                & Q(embedding_dim__gte=1),
            ),
        ]


class InboxState(models.TextChoices):
    RECEIVED = "received"  # waiting to be processed, or to be retried
    PARKED = "parked"  # a verify waiting for its enrolment or its model (D33)
    HELD = "held"  # a device delete over the delete rate limit, waiting for an operator (D36, D53)
    FINAL = "final"  # answered: its result is kept, its envelope gone


class WaitingFor(models.TextChoices):
    ENROLMENT = "enrolment"
    MODEL = "model"


class ResultStatus(models.TextChoices):
    OK = "ok"
    REJECTED = "rejected"
    ERROR = "error"


class IssuerKind(models.TextChoices):
    PERSONALID_ADMIN = "personalid_admin"
    IDENTITY_CLIENT = "identity_client"


def _retry_fields():
    """Each inbox row's own retry state: how many times it was taken, and when it may be taken again."""
    return {
        "attempts": models.PositiveIntegerField(default=0),
        "first_attempt_at": models.DateTimeField(null=True, blank=True),
        "next_attempt_at": models.DateTimeField(default=timezone.now),
        "last_error_code": models.CharField(max_length=64, null=True, blank=True),
    }


def _final_shape(prefix: str) -> list[models.CheckConstraint]:
    """A final row has its status, result and time; any other row has none. A rejection has a code,
    and nothing else does."""
    return [
        models.CheckConstraint(
            name=f"{prefix}_final_shape",
            condition=(Q(state=InboxState.FINAL) & _none_null("status", "result", "processed_at"))
            | (~Q(state=InboxState.FINAL) & _all_null("status", "result", "processed_at")),
        ),
        models.CheckConstraint(
            name=f"{prefix}_code_iff_rejected",
            condition=(Q(status=ResultStatus.REJECTED) & Q(code__isnull=False))
            | (~Q(status=ResultStatus.REJECTED) & Q(code__isnull=True))
            | Q(status__isnull=True),
        ),
    ]


class InboxAction(models.Model):
    """An action PersonalID put on the inbox (07 §6.2), kept by its action ID and processed once (D47).

    The consumer writes the row and only then deletes the SQS message, so a crash between the two
    loses nothing (04 V1c). The row keeps the envelope until the action is final, and everything else
    after it, for dedup and audit: its digest, the submitter, `received_at`, what the vault checked,
    its state and its result (D50; review B1.1). A parked verify keeps its envelope until it resolves.

    `action_id` is as PersonalID sent it, so it has passed only the ID loop's step 1. The type, vault
    key, Application and case are filled in as the vault checks them.
    """

    State = InboxState
    WaitingFor = WaitingFor
    Status = ResultStatus

    action_id = models.CharField(max_length=64, unique=True)
    submitter_uaid = models.CharField(max_length=10)
    received_at = models.DateTimeField()  # PersonalID's clock (05 §7.3)
    envelope_sha256 = models.CharField(max_length=64)
    envelope = models.TextField(null=True, blank=True)
    # A rejection decided when the message was taken in, before the envelope is opened.
    intake_code = models.CharField(max_length=40, null=True, blank=True)
    state = models.CharField(max_length=16, choices=InboxState.choices, default=InboxState.RECEIVED)
    waiting_for = models.CharField(max_length=16, choices=WaitingFor.choices, null=True, blank=True)
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    action_type = models.CharField(max_length=8, choices=ActionType.choices, null=True, blank=True)
    vault_key = models.CharField(max_length=64, null=True, blank=True)
    application_id = models.CharField(max_length=30, null=True, blank=True)
    case_id = models.CharField(max_length=64, null=True, blank=True)
    model_sha256 = models.CharField(max_length=64, null=True, blank=True)
    status = models.CharField(max_length=8, choices=ResultStatus.choices, null=True, blank=True)
    code = models.CharField(max_length=40, null=True, blank=True)
    # The result object as sent (05 §6).
    result = models.JSONField(null=True, blank=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    attempts, first_attempt_at, next_attempt_at, last_error_code = _retry_fields().values()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="inbox_action_formats",
                condition=_format("action_id", ids.COMPOSITE_ID_SYNTAX, nullable=False)
                & _format("submitter_uaid", ids.UAID, nullable=False)
                & _format("envelope_sha256", ids.SHA256_HEX, nullable=False)
                & _format("vault_key", ids.COMPOSITE_ID_SYNTAX)
                & _format("application_id", ids.APPLICATION_ID)
                & _format("case_id", ids.CASE_ID)
                & _format("model_sha256", ids.SHA256_HEX)
                & _format("intake_code", ids.CODE)
                & _format("code", ids.CODE)
                & _format("last_error_code", ids.SERVICE_ERROR_CODE),
            ),
            models.CheckConstraint(
                name="inbox_action_choices_known",
                condition=_one_of("state", InboxState)
                & _one_of("waiting_for", WaitingFor, nullable=True)
                & _one_of("action_type", ActionType, nullable=True)
                & _one_of("status", ResultStatus, nullable=True),
            ),
            models.CheckConstraint(
                name="inbox_action_envelope_until_final",
                condition=(Q(state=InboxState.FINAL) & Q(envelope__isnull=True))
                | (~Q(state=InboxState.FINAL) & Q(envelope__isnull=False)),
            ),
            models.CheckConstraint(
                name="inbox_action_parked_shape",
                condition=(Q(state=InboxState.PARKED) & _none_null("waiting_for", "vault", "vault_key"))
                | (~Q(state=InboxState.PARKED) & Q(waiting_for__isnull=True)),
            ),
            models.CheckConstraint(
                name="inbox_action_held_shape",
                condition=~Q(state=InboxState.HELD)
                | (Q(action_type=ActionType.DELETE) & _none_null("vault", "vault_key", "application_id")),
            ),
            *_final_shape("inbox_action"),
        ]
        indexes = [
            models.Index(
                fields=["next_attempt_at", "received_at"],
                condition=Q(state=InboxState.RECEIVED),
                name="inbox_action_due",
            ),
            models.Index(
                fields=["vault", "vault_key", "received_at"],
                condition=Q(state=InboxState.PARKED),
                name="inbox_action_parked_key",
            ),
            models.Index(fields=["received_at"], condition=Q(state=InboxState.PARKED), name="inbox_action_parked_age"),
            models.Index(fields=["vault", "vault_key"], condition=Q(state=InboxState.HELD), name="inbox_action_held"),
            # A vault key's scored verifies, which the verify limit counts (D51).
            models.Index(
                fields=["vault", "vault_key", "processed_at"],
                condition=Q(action_type=ActionType.VERIFY, status=ResultStatus.OK),
                name="inbox_action_verify_scored",
            ),
        ]

    def __str__(self) -> str:
        return self.action_id


class InboxCommand(models.Model):
    """A command PersonalID put on the inbox (07 §6.2), kept by its command ID and processed once
    (D47). `message` is the command as received: it passed the strict parser and the inbox command
    wrapper's schema. A command whose arguments or issuer the vault refuses is kept with `intake_code`
    `ARGS_INVALID`, so it is still answered."""

    State = InboxState
    Status = ResultStatus
    IssuerKind = IssuerKind

    command_id = models.UUIDField(unique=True)
    command = models.CharField(max_length=40)
    issued_at = models.DateTimeField()  # PersonalID's clock
    issued_by_kind = models.CharField(max_length=20, choices=IssuerKind.choices)
    issued_by_ref = models.CharField(max_length=20)  # a PersonalID primary key (R8)
    message = models.JSONField()
    intake_code = models.CharField(max_length=40, null=True, blank=True)
    state = models.CharField(max_length=16, choices=InboxState.choices, default=InboxState.RECEIVED)
    status = models.CharField(max_length=8, choices=ResultStatus.choices, null=True, blank=True)
    code = models.CharField(max_length=40, null=True, blank=True)
    result = models.JSONField(null=True, blank=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    attempts, first_attempt_at, next_attempt_at, last_error_code = _retry_fields().values()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="inbox_command_formats",
                condition=_format("command", r"[a-z][a-z_]{0,39}", nullable=False)
                & _format("issued_by_ref", r"[1-9][0-9]{0,18}", nullable=False)
                & _format("intake_code", ids.CODE)
                & _format("code", ids.CODE)
                & _format("last_error_code", ids.SERVICE_ERROR_CODE),
            ),
            models.CheckConstraint(
                name="inbox_command_choices_known",
                condition=Q(state__in=[InboxState.RECEIVED, InboxState.FINAL])
                & _one_of("issued_by_kind", IssuerKind)
                & _one_of("status", ResultStatus, nullable=True),
            ),
            *_final_shape("inbox_command"),
        ]
        indexes = [
            models.Index(
                fields=["next_attempt_at", "issued_at"],
                condition=Q(state=InboxState.RECEIVED),
                name="inbox_command_due",
            ),
        ]

    def __str__(self) -> str:
        return str(self.command_id)


class FlagNotice(models.Model):
    """An anomaly PersonalID detected and refused at submission, forwarded so V3 reports it with the
    vault's own (07 §6.2; D47 item 7). Recorded once, by its flag ID; it touches no entry. The IDs are
    PersonalID's claims, so they are kept as sent, unchecked beyond their schema."""

    flag_id = models.UUIDField(unique=True)
    code = models.CharField(max_length=40)
    vault_id = models.CharField(max_length=30)
    application_id = models.CharField(max_length=30)
    submitter_uaid = models.CharField(max_length=10)
    received_at = models.DateTimeField()
    action_type = models.CharField(max_length=8, choices=ActionType.choices)
    action_id = models.CharField(max_length=64, null=True, blank=True)
    vault_key = models.CharField(max_length=64, null=True, blank=True)
    related_action_id = models.CharField(max_length=64, null=True, blank=True)
    envelope_sha256 = models.CharField(max_length=64)
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="flag_notice_formats",
                condition=_format("code", ids.CODE, nullable=False)
                & _format("vault_id", ids.VAULT_ID, nullable=False)
                & _format("application_id", ids.APPLICATION_ID, nullable=False)
                & _format("submitter_uaid", ids.UAID, nullable=False)
                & _format("envelope_sha256", ids.SHA256_HEX, nullable=False)
                & _format("action_id", ids.COMPOSITE_ID_SYNTAX)
                & _format("vault_key", ids.COMPOSITE_ID_SYNTAX)
                & _format("related_action_id", ids.COMPOSITE_ID_SYNTAX)
                & _one_of("action_type", ActionType),
            ),
        ]
        indexes = [models.Index(fields=["vault_id", "recorded_at"], name="flag_notice_by_vault")]

    def __str__(self) -> str:
        return str(self.flag_id)


class DeleteSource(models.TextChoices):
    DEVICE = "device"  # a delete action
    ADMIN = "admin"  # a `delete_entry` command (D47)


class DeleteReason(models.TextChoices):
    # identity-protocols' delete reasons (05 §3.3; 07 §5).
    CONSENT_WITHDRAWN = "consent_withdrawn"
    DUPLICATE_ENROLMENT = "duplicate_enrolment"
    ERROR = "error"
    OTHER = "other"


class DeletionQuerySet(models.QuerySet):
    def standing(self):
        """Deletes not undone: an entry stays withdrawn while any of its deletes stands."""
        return self.filter(undone_at__isnull=True)

    def held(self):
        """Deletes held by the delete rate limit, waiting for an operator."""
        return self.standing().filter(held_at__isnull=False, released_at__isnull=True)


class Deletion(models.Model):
    """One delete that took effect: a device's delete action, or an admin's `delete_entry` command
    (D47), which withdrew an entry or pre-tombstoned its key (04 V1d).

    It is the delete's own record, beside the entry's state, and outlives an undo:
    - the delete rate limit counts a submitter's device deletes here, undone ones included (D53);
    - a held delete waits here (`held_at`), its entry already out of matching, until an operator
      releases it (`released_at`) or undoes it;
    - an undo marks the delete it undid (`undone_at`), and `entry_reinstated` names that delete to
      PersonalID by its action or command ID (`ref`).

    Every delete that reaches a key is recorded, a second one too: an entry stays withdrawn while any
    of its deletes stands (D53). `pre_tombstoned` says the key had no enrolment when the delete took
    effect. Times are the worker's clock.
    """

    Source = DeleteSource
    Reason = DeleteReason

    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="deletions")
    vault_key = models.CharField(max_length=64)
    source = models.CharField(max_length=8, choices=DeleteSource.choices)
    action_id = models.CharField(max_length=64, unique=True, null=True, blank=True)  # a device delete's
    command_id = models.UUIDField(unique=True, null=True, blank=True)  # an admin delete's
    submitter_uaid = models.CharField(max_length=10, null=True, blank=True)  # a device delete's
    # Whether the submitter enrolled the entry. None for an admin delete, and for a pre-tombstone,
    # whose enroller isn't known yet.
    by_enroller = models.BooleanField(null=True)
    pre_tombstoned = models.BooleanField()
    case_id = models.CharField(max_length=64, null=True, blank=True)
    reason = models.CharField(max_length=32, choices=DeleteReason.choices)
    deleted_at = models.DateTimeField()
    held_at = models.DateTimeField(null=True, blank=True)
    released_at = models.DateTimeField(null=True, blank=True)
    undone_at = models.DateTimeField(null=True, blank=True)

    objects = DeletionQuerySet.as_manager()

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="deletion_formats",
                condition=_format("vault_key", ids.COMPOSITE_ID, nullable=False)
                & _format("action_id", ids.COMPOSITE_ID)
                & _format("submitter_uaid", ids.UAID)
                & _format("case_id", ids.CASE_ID),
            ),
            models.CheckConstraint(
                name="deletion_choices_known",
                condition=_one_of("source", DeleteSource) & _one_of("reason", DeleteReason),
            ),
            # A device delete names its action and submitter; an admin delete its command, and it is
            # never held (D47).
            models.CheckConstraint(
                name="deletion_source_shape",
                condition=(
                    Q(source=DeleteSource.DEVICE)
                    & _none_null("action_id", "submitter_uaid")
                    & Q(command_id__isnull=True)
                )
                | (
                    Q(source=DeleteSource.ADMIN)
                    & Q(command_id__isnull=False)
                    & _all_null("action_id", "submitter_uaid", "by_enroller", "held_at")
                ),
            ),
            models.CheckConstraint(
                name="deletion_enroller_known",
                condition=~Q(pre_tombstoned=True) | Q(by_enroller__isnull=True),
            ),
            models.CheckConstraint(
                name="deletion_released_once_held",
                condition=Q(released_at__isnull=True) | Q(held_at__isnull=False),
            ),
        ]
        indexes = [
            # The delete rate limit's counts (D53).
            models.Index(
                fields=["vault", "submitter_uaid", "deleted_at"],
                condition=Q(source=DeleteSource.DEVICE),
                name="deletion_by_submitter",
            ),
            models.Index(fields=["vault", "vault_key"], condition=Q(undone_at__isnull=True), name="deletion_standing"),
        ]

    @property
    def ref(self) -> str:
        """The delete's own ID, as PersonalID knows it: its action ID, or its command's ID."""
        return self.action_id or str(self.command_id)

    @property
    def is_held(self) -> bool:
        return self.held_at is not None and self.released_at is None and self.undone_at is None

    def __str__(self) -> str:
        return self.ref


class OutgoingType(models.TextChoices):
    ACTION_RESULT = "action_result"
    COMMAND_RESULT = "command_result"
    TRANSPORT_KEY_PUBLISHED = "transport_key_published"
    ENTRY_REINSTATED = "entry_reinstated"


class OutgoingMessage(models.Model):
    """A message for the outbox (07 §6.3), as the compact JSON it is sent as. It is written in the
    transaction that makes the change it reports, so it exists exactly when that change commits, and
    deleted once the outbox has taken it (`worker.sending`)."""

    Type = OutgoingType

    message_type = models.CharField(max_length=32, choices=OutgoingType.choices)
    body = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="outgoing_message_type_known", condition=_one_of("message_type", OutgoingType)
            ),
        ]


class DecisionKind(models.TextChoices):
    DRAIN_INBOX_DLQ = "drain_inbox_dlq"
    RELEASE_HELD_DELETE = "release_held_delete"
    UNDO_DELETE = "undo_delete"


class DecisionReason(models.TextChoices):
    """Why an operator released or undid a delete: a closed list, since the vault log can't be
    deleted and must never hold free text (D53)."""

    REVIEWED = "reviewed"  # a release, after reviewing the hold
    MISTAKEN_DELETE = "mistaken_delete"
    MALICIOUS_DELETE = "malicious_delete"
    OTHER = "other"


class OperatorDecision(models.Model):
    """An operator's request to the worker (08 §5.1), written by the operator's database login and
    only read by the worker's. Draining the inbox's dead-letter queue is the first (08 §5.3). V1d adds
    releasing a held delete and undoing a delete. Each names the delete by its own ID, a device's
    `action_id` or a `delete_entry` command's ID, never just its vault key, so it acts on the delete
    the operator reviewed (D53); and each says why."""

    Kind = DecisionKind

    decision_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    kind = models.CharField(max_length=32, choices=DecisionKind.choices)
    # The operator's IAM role session name, as the vault log records an operator (R8).
    requested_by = models.CharField(max_length=128)
    requested_at = models.DateTimeField(db_default=Now(), editable=False)
    delete_action_id = models.CharField(max_length=64, null=True, blank=True)
    delete_command_id = models.UUIDField(null=True, blank=True)
    reason = models.CharField(max_length=32, choices=DecisionReason.choices, null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="operator_decision_choices_known",
                condition=_one_of("kind", DecisionKind) & _one_of("reason", DecisionReason, nullable=True),
            ),
            models.CheckConstraint(
                name="operator_decision_formats", condition=_format("delete_action_id", ids.COMPOSITE_ID)
            ),
            # A drain names nothing. A release names a device delete, the only kind ever held; an undo
            # names one delete, a device's or an admin's. Both say why.
            models.CheckConstraint(
                name="operator_decision_kind_shape",
                condition=(
                    Q(kind=DecisionKind.DRAIN_INBOX_DLQ) & _all_null("delete_action_id", "delete_command_id", "reason")
                )
                | (
                    Q(kind=DecisionKind.RELEASE_HELD_DELETE)
                    & _none_null("delete_action_id", "reason")
                    & Q(delete_command_id__isnull=True)
                )
                | (
                    Q(kind=DecisionKind.UNDO_DELETE)
                    & Q(reason__isnull=False)
                    & (
                        (Q(delete_action_id__isnull=False) & Q(delete_command_id__isnull=True))
                        | (Q(delete_action_id__isnull=True) & Q(delete_command_id__isnull=False))
                    )
                ),
            ),
        ]

    def __str__(self) -> str:
        return str(self.decision_id)


class DecisionOutcome(models.TextChoices):
    """What carrying out a release or an undo did."""

    RELEASED = "released"
    UNDONE = "undone"  # and the entry matches again
    STILL_DELETED = "still_deleted"  # undone, but another of the entry's deletes still stands
    NOT_HELD = "not_held"  # a release of a delete that isn't held
    NOT_DELETED = "not_deleted"  # an undo of a delete the vault doesn't have, or already undid
    PURGED = "purged"  # an undo after the key material was purged
    WINDOW_CLOSED = "window_closed"  # an undo past the delete's 72 hours
    ENROLMENT_DISCARDED = "enrolment_discarded"  # an undo of a pre-tombstone that discarded an enrolment


class DecisionRun(models.Model):
    """The worker carrying out one operator decision, once: claimed by creating this row."""

    Outcome = DecisionOutcome

    decision = models.OneToOneField(OperatorDecision, on_delete=models.PROTECT, related_name="run")
    claimed_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)
    # For a drain: the messages taken into the inbox, and those left on the dead-letter queue.
    taken = models.PositiveIntegerField(default=0)
    left = models.PositiveIntegerField(default=0)
    # For a release or an undo.
    outcome = models.CharField(max_length=24, choices=DecisionOutcome.choices, null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="decision_run_outcome_known", condition=_one_of("outcome", DecisionOutcome, nullable=True)
            ),
        ]

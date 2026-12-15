"""The vault's data model, as V1a starts it. Later units extend it:

- the action worker's inbox table (V1c);
- the transport and at-rest key records (V1b);
- the delete rate limit's hold state (V1d);
- the registered models (V2).

What is fixed here is the shape every later unit relies on:

- a `Vault` is one data container, keyed by `vault_id` (05 §1.1; D19);
- an `Entry` is one enrolment, or a pre-tombstone, keyed by the full vault key (D32). Its template set
  is encrypted under its own data key, and its row carries that key wrapped by the at-rest key (05 §5);
- a `LogEvent` is the vault log (R8): append-only, holding no biometric data. Rows are written in
  the same transaction as the change they record, then shipped to the object-locked bucket
  (`shipped_at`), so a log write can never be lost while its change commits (08 §8).
"""

import uuid

from django.core.validators import RegexValidator
from django.db import models
from django.db.models import Q
from django.utils import timezone

_CROCKFORD = "0-9a-hjkmnp-tv-z"
vault_id_validator = RegexValidator(rf"^vlt_[{_CROCKFORD}]{{26}}$")
uaid_validator = RegexValidator(rf"^[{_CROCKFORD}]{{10}}$")
composite_id_validator = RegexValidator(r"^[a-z0-9-]{1,64}$")
sha256_validator = RegexValidator(r"^[0-9a-f]{64}$")


class Vault(models.Model):
    class State(models.TextChoices):
        ACTIVE = "active"
        REMOVED = "removed"

    vault_id = models.CharField(max_length=30, unique=True, validators=[vault_id_validator])
    state = models.CharField(max_length=10, choices=State.choices, default=State.ACTIVE)
    created_at = models.DateTimeField(default=timezone.now)
    removed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                name="vault_removed_at_iff_removed",
                condition=Q(state="removed", removed_at__isnull=False) | Q(state="active", removed_at__isnull=True),
            ),
        ]

    def __str__(self) -> str:
        return self.vault_id


class Entry(models.Model):
    """One vault key's state. Only `active` entries are matched.

    - `active`: an enrolment with its encrypted template set.
    - `withdrawn`: deleted. It left matching at once; its key material is purged once `purge_after`
      passes (72 hours, D36), and `purged_at` records that.
    - `pre_tombstone`: a delete that arrived before its enrolment (D33). It has no key material,
      and a later enrolment for the key is discarded.
    """

    class Status(models.TextChoices):
        ACTIVE = "active"
        WITHDRAWN = "withdrawn"
        PRE_TOMBSTONE = "pre_tombstone"

    class Hand(models.TextChoices):
        LEFT = "left"
        RIGHT = "right"

    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, related_name="entries")
    vault_key = models.CharField(max_length=64, validators=[composite_id_validator])
    status = models.CharField(max_length=16, choices=Status.choices)
    # The case the enrolment, or the delete that pre-tombstoned the key, named. An admin delete
    # names no case (D47), so a pre-tombstone it leaves has none.
    case_id = models.CharField(max_length=64, null=True, blank=True)
    consent_ref = models.CharField(max_length=64, null=True, blank=True)
    enrolled_by_uaid = models.CharField(max_length=10, null=True, blank=True, validators=[uaid_validator])
    enrol_action_id = models.CharField(max_length=64, null=True, blank=True, validators=[composite_id_validator])
    model_sha256 = models.CharField(max_length=64, null=True, blank=True, validators=[sha256_validator])
    hand = models.CharField(max_length=5, choices=Hand.choices, null=True, blank=True)
    strategy = models.CharField(max_length=64, null=True, blank=True)
    # The template set: AES-256-GCM under the entry's data key, with the vault key's ASCII bytes as
    # additional data (05 §5). The data key is stored only wrapped by the at-rest key, under the
    # encryption context {vault_id, vault_key}.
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
            # Key material is all present or all gone: a purge removes it together.
            models.CheckConstraint(
                name="entry_key_material_together",
                condition=Q(wrapped_data_key__isnull=True, nonce__isnull=True, ciphertext__isnull=True)
                | Q(wrapped_data_key__isnull=False, nonce__isnull=False, ciphertext__isnull=False),
            ),
            models.CheckConstraint(
                name="entry_active_has_enrolment",
                condition=~Q(status="active")
                | Q(
                    wrapped_data_key__isnull=False,
                    case_id__isnull=False,
                    consent_ref__isnull=False,
                    enrolled_by_uaid__isnull=False,
                    enrol_action_id__isnull=False,
                    model_sha256__isnull=False,
                    hand__isnull=False,
                    strategy__isnull=False,
                ),
            ),
            models.CheckConstraint(
                name="entry_pre_tombstone_has_no_keys",
                condition=~Q(status="pre_tombstone") | Q(wrapped_data_key__isnull=True),
            ),
            models.CheckConstraint(
                name="entry_withdrawn_has_purge_time",
                condition=~Q(status="withdrawn") | Q(withdrawn_at__isnull=False, purge_after__isnull=False),
            ),
            models.CheckConstraint(
                name="entry_purged_has_no_keys",
                condition=Q(purged_at__isnull=True) | Q(wrapped_data_key__isnull=True),
            ),
        ]
        indexes = [models.Index(fields=["status", "purge_after"], name="entry_purge_due")]

    def __str__(self) -> str:
        return self.vault_key


class LogEventQuerySet(models.QuerySet):
    def delete(self):
        raise TypeError("the vault log is append-only")

    def update(self, **kwargs):
        if set(kwargs) != {"shipped_at"}:
            raise TypeError("the vault log is append-only; only shipped_at may be set")
        return super().update(**kwargs)


class LogEvent(models.Model):
    """One vault-log record (R8): who, what, when and why, with no biometric data.

    Append-only. Django refuses updates and deletes here, and a database trigger (migration 0002)
    refuses them for anyone, so only `shipped_at` can be set, once. I1a's database grants give the
    worker no delete or truncate rights on this table either.
    """

    class Kind(models.TextChoices):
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

    event_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    occurred_at = models.DateTimeField(default=timezone.now)
    vault = models.ForeignKey(Vault, on_delete=models.PROTECT, null=True, related_name="log_events")
    kind = models.CharField(max_length=16, choices=Kind.choices)
    action_type = models.CharField(max_length=8, null=True, blank=True)
    actor_kind = models.CharField(max_length=20, choices=ActorKind.choices)
    actor_ref = models.CharField(max_length=128)
    action_id = models.CharField(max_length=64, null=True, blank=True, validators=[composite_id_validator])
    command_id = models.UUIDField(null=True, blank=True)
    flag_id = models.UUIDField(null=True, blank=True)
    vault_key = models.CharField(max_length=64, null=True, blank=True, validators=[composite_id_validator])
    case_id = models.CharField(max_length=64, null=True, blank=True)
    code = models.CharField(max_length=40, null=True, blank=True)
    reason = models.CharField(max_length=32, null=True, blank=True)
    shipped_at = models.DateTimeField(null=True, blank=True)

    objects = LogEventQuerySet.as_manager()

    class Meta:
        indexes = [models.Index(fields=["shipped_at", "occurred_at"], name="log_event_unshipped")]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise TypeError("the vault log is append-only")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise TypeError("the vault log is append-only")

    def __str__(self) -> str:
        return str(self.event_id)

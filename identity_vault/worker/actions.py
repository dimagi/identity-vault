"""Processing an inbox action, once (04 V1c; 05 §7.2-§7.3; 07 §6.2).

The worker claims a due row (`attempts.claim`), then works on it in one transaction holding the row:

1. **Opens and re-checks** the envelope as the vault, answering the first failure:
   - a mismatch the intake found (`ACTION_ID_MISMATCH`, `ENVELOPE_SHA256_MISMATCH`);
   - the header (identity-protocols' `parse_header`);
   - the key: a `kid` the vault doesn't have is `DECRYPT_FAILED`, and a retired one is `KEY_RETIRED`
     for an envelope PersonalID received at or after its retirement, checked before it is used;
   - decryption with that key, through the key provider (`open_envelope`). The vault is the one whose
     key decrypted;
   - an `application_id` that isn't that vault's is `APPLICATION_MISMATCH`;
   - the ID loop on the action ID and the vault key, as the vault's Application allows, taking
     PersonalID's word for the submitter (05 §1.3); then the context;
   - the record (`check_record`, against the registered model's size once there is one), and a
     matcher for its modality that accepts its strategy, or `RECORD_INVALID`.
2. **Acts** under the vault key's lock (`locks.lock_vault_key`), looking the entry up by the full
   vault key, never its slug (D32):
   - **enrol:** with no entry, seals the record's templates under a fresh data key and stores them
     (05 §5), then scores the key's parked verifies in `received_at` order. On a pre-tombstone it is
     discarded: `ENTRY_WITHDRAWN` if it names the delete's case or the delete named none, else
     `CASE_MISMATCH`. A key that has an entry is `VAULT_KEY_EXISTS`;
   - **verify:** on a withdrawn key it is `ENTRY_WITHDRAWN`. With no entry it parks until the
     enrolment arrives, and with no registered model until the model is registered (V2) (D33). Over
     the verify limit it is `RATE_LIMITED` (D51); otherwise it is scored by its modality's matcher,
     and its samples go with the envelope;
   - **delete:** with no entry, pre-tombstones the key, and discards its parked verifies as
     `ENTRY_WITHDRAWN` (D33). A delete of an existing entry is V1d's, and until then is `error` (D51).
3. **Answers** in the same transaction: the result is kept on the row, the envelope is dropped, the
   vault-log entry is written, and the result is queued for the outbox (`worker.sending`).

Steps 1 to 3 run in one savepoint, so a failure anywhere in them, answering included, leaves the row
as it was. The failure is then retried or answered `error` (`attempts.classify`).

A parked verify resolves when what it waits for arrives, or after 30 days from PersonalID's
`received_at` (`expire_parked`): `ENROLMENT_NOT_RECEIVED`, or `MODEL_NOT_REGISTERED`, with its
samples discarded (05 §7.3).
"""

import enum
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.db import transaction
from identity_protocols import encoding, envelope, records, resources
from identity_protocols import ids as protocol_ids
from identity_protocols.actions import ActionType
from identity_protocols.errors import Code, ProtocolError

from identity_vault import logs, outbox
from identity_vault.core.models import (
    Application,
    Entry,
    InboxAction,
    InboxState,
    KeyRecord,
    LogEvent,
    RegisteredModel,
    Vault,
    WaitingFor,
)
from identity_vault.core.vault_keys import current_key
from identity_vault.keys import DecryptFailed, KeyProvider
from identity_vault.keys.entries import SealedTemplates, open_templates, seal_templates
from identity_vault.matching import MatcherRefused
from identity_vault.worker import attempts, codes, locks, results, sending
from identity_vault.worker.context import Context
from identity_vault.worker.results import Final

log = logging.getLogger("identity_vault.actions")
logs.register_events(
    "action.processed", "action.rejected", "action.failed", "action.retry", "action.parked", "expiry.done"
)

PARK_DAYS = resources.limits()["park_days"]
# What an enrolment's record keeps when sealed (05 §3.1): anything else in it is discarded.
_RECORD_FIELDS = ("ver", "modality", "hand", "strategy", "model", "templates")
_POSE_FIELDS = ("rotation", "scale")


@dataclass(frozen=True)
class Checked:
    """An action that passed every check, with what acting on it needs."""

    vault: Vault
    header: dict
    model: RegisteredModel | None  # None for a delete, or until the model is registered (V2)
    record: dict = field(repr=False)
    plaintext: bytes = field(repr=False)


@dataclass(frozen=True)
class Park:
    waiting_for: str


class Then(enum.Enum):
    """What an answer sets off for the vault key's parked verifies."""

    SCORE_PARKED = "score_parked"  # an enrolment arrived
    DISCARD_PARKED = "discard_parked"  # a delete pre-tombstoned the key


@dataclass(frozen=True)
class Outcome:
    answer: Final | Park
    then: Then | None = None


def process_next(ctx: Context) -> bool:
    """Process the oldest due action, if there is one."""
    pk = attempts.claim(InboxAction, ctx.now(), ("received_at", "pk"))
    if pk is None:
        return False
    process(pk, ctx)
    return True


def process(pk: int, ctx: Context) -> None:
    now = ctx.now()
    with transaction.atomic():
        row = InboxAction.objects.select_for_update().get(pk=pk)
        if row.state == InboxState.RECEIVED:
            _settle(row, ctx, now)


def _settle(row: InboxAction, ctx: Context, now: datetime) -> None:
    """Work on a locked row and answer it, in a savepoint; on any failure, retry it or answer `error`."""
    try:
        with transaction.atomic():
            _answer(row, _work(row, ctx), ctx, now)
    except Exception as error:  # noqa: BLE001 - every failure is classified: retried, or answered `error`
        failure = attempts.classify(error, row, now)
        row.refresh_from_db()  # the savepoint rolled back; the object may hold the failed attempt's state
        if failure.retry:
            log.warning("action.retry", extra=_ids(row, error_code=failure.code, attempt=row.attempts), exc_info=error)
            _retry(row, failure.code, now)
        else:
            log.error("action.failed", extra=_ids(row, error_code=failure.code), exc_info=error)
            row.last_error_code = failure.code
            row.action_type, row.vault_key = results.header_echo(row.envelope)
            _answer(row, Outcome(results.failed()), ctx, now)


def _work(row: InboxAction, ctx: Context) -> Outcome:
    row.action_type, row.vault_key = results.header_echo(row.envelope)
    if row.intake_code:
        return Outcome(results.rejected(row.intake_code))
    checked = _open(row, ctx)
    if not isinstance(checked, Checked):
        return Outcome(checked)
    locks.lock_vault_key(checked.vault.vault_id, row.vault_key)
    entry = Entry.objects.filter(vault=checked.vault, vault_key=row.vault_key).first()
    handle = {ActionType.ENROLL: _enrol, ActionType.VERIFY: _verify, ActionType.DELETE: _delete}
    return handle[checked.header["type"]](row, checked, entry, ctx)


def _open(row: InboxAction, ctx: Context) -> Checked | Final:
    """Open the envelope and re-check it as the vault (this module's step 1). The row takes each
    header value only once it is checked, so whatever is kept on it fits its columns."""
    try:
        parsed = envelope.parse_header(row.envelope)
    except ProtocolError as error:
        return results.rejected(error.code)
    header = parsed.header
    row.action_type = header["type"]

    key = KeyRecord.objects.select_related("vault").filter(kid=parsed.kid, kind=KeyRecord.Kind.TRANSPORT).first()
    if key is None:
        return results.rejected(Code.DECRYPT_FAILED)
    if key.retired_at is not None and row.received_at >= key.retired_at:
        return results.rejected(codes.KEY_RETIRED)
    row.vault = key.vault
    try:
        opened = envelope.open_envelope(row.envelope, _unwrap_with(ctx.provider))
    except ProtocolError as error:
        return results.rejected(error.code)

    application = Application.objects.filter(vault=key.vault, application_id=header["application_id"]).first()
    if application is None:
        return results.rejected(codes.APPLICATION_MISMATCH)
    submitter = protocol_ids.SubmissionContext(submitter_uaid=row.submitter_uaid)
    try:
        protocol_ids.check_id(header["action_id"], protocol_ids.Role.ACTION_ID, submitter, application.id_schemes)
        role = protocol_ids.Role.for_vault_key(header["type"])
        protocol_ids.check_id(header["vault_key"], role, submitter, application.id_schemes)
        envelope.check_context(header)
    except ProtocolError as error:
        return results.rejected(error.code)
    # The IDs and context have passed: from here the row names its Application, and the vault log
    # may name its IDs (`finalize`).
    row.vault_key = header["vault_key"]
    row.application_id = application.application_id
    row.case_id = header["context"].get("case_id")

    model = None
    if header["type"] != ActionType.DELETE:
        row.model_sha256 = header["model_sha256"]
        model = RegisteredModel.objects.filter(vault=key.vault, model_sha256=row.model_sha256).first()
    try:
        # Before its model is registered, the record is checked against its own declared size; the
        # registered size is checked once the model is (V2).
        record = records.check_record(
            header["type"], opened.plaintext, header.get("model_sha256"), model.embedding_dim if model else None
        )
    except ProtocolError as error:
        return results.rejected(error.code)
    if header["type"] != ActionType.DELETE:
        matcher = ctx.matchers.get(record["modality"])
        if matcher is None or not matcher.accepts(header["type"], record["strategy"]):
            return results.rejected(Code.RECORD_INVALID)
    return Checked(vault=key.vault, header=header, model=model, record=record, plaintext=opened.plaintext)


def _enrol(row: InboxAction, checked: Checked, entry: Entry | None, ctx: Context) -> Outcome:
    if entry is not None and entry.status == Entry.Status.PRE_TOMBSTONE:
        # The delete came first (D33). The templates are discarded with the envelope.
        same_case = entry.case_id is None or entry.case_id == row.case_id
        return Outcome(results.rejected(codes.ENTRY_WITHDRAWN if same_case else codes.CASE_MISMATCH))
    if entry is not None:
        return Outcome(results.rejected(codes.VAULT_KEY_EXISTS))
    vault_id = checked.vault.vault_id
    at_rest = current_key(vault_id, KeyRecord.Kind.AT_REST)
    sealed = seal_templates(ctx.provider, at_rest.kid, vault_id, row.vault_key, _sealable(checked.record))
    record = checked.record
    Entry.objects.create(
        vault=checked.vault,
        vault_key=row.vault_key,
        status=Entry.Status.ACTIVE,
        case_id=row.case_id,
        consent_ref=checked.header["context"]["consent_ref"],
        enrolled_by_uaid=row.submitter_uaid,
        enrol_action_id=row.action_id,
        modality=record["modality"],
        model_sha256=row.model_sha256,
        hand=record["hand"],
        strategy=record["strategy"],
        at_rest_key_id=sealed.at_rest_kid,
        wrapped_data_key=sealed.wrapped_data_key,
        nonce=sealed.nonce,
        ciphertext=sealed.ciphertext,
        created_at=ctx.now(),
    )
    body = {"hand": record["hand"], "templates_stored": len(record["templates"])}
    return Outcome(results.ok(body, row.model_sha256), then=Then.SCORE_PARKED)


def _sealable(record: dict) -> bytes:
    """The enrolment record as stored: its known fields only, so nothing else the identity app put in
    it is kept (05 §3.1)."""
    kept = {name: record[name] for name in _RECORD_FIELDS}
    kept["templates"] = [{"pose": _pose(t["pose"]), "vector": t["vector"]} for t in record["templates"]]
    return encoding.dumps_compact(kept).encode("ascii")


def _pose(pose):
    return {name: pose[name] for name in _POSE_FIELDS} if isinstance(pose, dict) else None


def _verify(row: InboxAction, checked: Checked, entry: Entry | None, ctx: Context) -> Outcome:
    if entry is not None and entry.status != Entry.Status.ACTIVE:
        return Outcome(results.rejected(codes.ENTRY_WITHDRAWN))
    if entry is None:
        return Outcome(Park(WaitingFor.ENROLMENT))
    if checked.model is None:
        return Outcome(Park(WaitingFor.MODEL))
    window_start = ctx.now() - timedelta(hours=ctx.limits.verify_window_hours)
    scored = InboxAction.objects.filter(
        vault=checked.vault,
        vault_key=row.vault_key,
        action_type=ActionType.VERIFY,
        status=InboxAction.Status.OK,
        processed_at__gt=window_start,
    ).count()
    if scored >= ctx.limits.verify_limit:
        return Outcome(results.rejected(codes.RATE_LIMITED))
    enrolment = encoding.loads(open_templates(ctx.provider, _sealed(entry), checked.vault.vault_id, row.vault_key))
    matcher = ctx.matchers.get(checked.record["modality"])
    try:
        score = matcher.score(enrolment, checked.record, checked.model.default_threshold)
    except MatcherRefused as refused:
        return Outcome(results.rejected(refused.code))
    return Outcome(results.ok(score.result(), row.model_sha256))


def _sealed(entry: Entry) -> SealedTemplates:
    return SealedTemplates(
        at_rest_kid=entry.at_rest_key_id,
        wrapped_data_key=bytes(entry.wrapped_data_key),
        nonce=bytes(entry.nonce),
        ciphertext=bytes(entry.ciphertext),
    )


def _delete(row: InboxAction, checked: Checked, entry: Entry | None, ctx: Context) -> Outcome:
    if entry is not None and entry.status != Entry.Status.PRE_TOMBSTONE:
        return Outcome(results.failed())  # deleting an entry is V1d's; until then, `error` (D51)
    if entry is None:
        Entry.objects.create(
            vault=checked.vault,
            vault_key=row.vault_key,
            status=Entry.Status.PRE_TOMBSTONE,
            case_id=row.case_id,
            delete_action_id=row.action_id,
            deleted_at=ctx.now(),
            created_at=ctx.now(),
        )
        LogEvent.objects.create(
            vault=checked.vault,
            kind=LogEvent.Kind.PRE_TOMBSTONE,
            actor_kind=LogEvent.ActorKind.UAID,
            actor_ref=row.submitter_uaid,
            action_type=ActionType.DELETE,
            action_id=row.action_id,
            vault_key=row.vault_key,
            envelope_sha256=row.envelope_sha256,
            case_id=row.case_id,
            reason=checked.record["reason"],
        )
    # A delete never parks; the key's parked verifies are discarded unscored (D33).
    return Outcome(results.ok({"tombstoned": True}), then=Then.DISCARD_PARKED)


def _answer(row: InboxAction, outcome: Outcome, ctx: Context, now: datetime) -> None:
    if isinstance(outcome.answer, Park):
        _park(row, outcome.answer)
        return
    finalize(row, outcome.answer, now)
    if outcome.then is Then.SCORE_PARKED:
        _score_parked(row, ctx, now)
    elif outcome.then is Then.DISCARD_PARKED:
        for parked in _parked(row.vault, row.vault_key):
            finalize(parked, results.rejected(codes.ENTRY_WITHDRAWN), now)


def _score_parked(enrolment: InboxAction, ctx: Context, now: datetime) -> None:
    """An enrolment's parked verifies, oldest first by PersonalID's `received_at` (05 §7.3), each
    settled on its own: one that fails doesn't undo the enrolment."""
    expired_before = now - timedelta(days=PARK_DAYS)
    for parked in _parked(enrolment.vault, enrolment.vault_key, WaitingFor.ENROLMENT):
        if parked.received_at <= expired_before:
            finalize(parked, results.rejected(codes.ENROLMENT_NOT_RECEIVED), now)
            continue
        # Its retries count from here, not from when it parked.
        parked.first_attempt_at = now
        parked.save(update_fields=["first_attempt_at"])
        _settle(parked, ctx, now)


def _parked(vault: Vault, vault_key: str, waiting_for: str | None = None):
    """The key's parked verifies, oldest first, each locked as it is reached, so only one envelope is
    in memory at a time. The caller holds the vault key's lock."""
    rows = InboxAction.objects.filter(state=InboxState.PARKED, vault=vault, vault_key=vault_key)
    if waiting_for is not None:
        rows = rows.filter(waiting_for=waiting_for)
    for pk in list(rows.order_by("received_at", "pk").values_list("pk", flat=True)):
        row = InboxAction.objects.select_for_update().filter(pk=pk, state=InboxState.PARKED).first()
        if row is not None:
            yield row


def expire_parked(ctx: Context, batch: int = 100) -> int:
    """Answer the verifies parked for longer than the protocol allows, counted from PersonalID's
    `received_at` (05 §7.3). Returns how many."""
    now = ctx.now()
    cutoff = now - timedelta(days=PARK_DAYS)
    due = InboxAction.objects.filter(state=InboxState.PARKED, received_at__lte=cutoff).order_by("received_at", "pk")
    expired = 0
    for pk, vault_id, vault_key in list(due.values_list("pk", "vault__vault_id", "vault_key")[:batch]):
        with transaction.atomic():
            # The vault key's lock first, then the row, as an enrolment takes them.
            locks.lock_vault_key(vault_id, vault_key)
            row = InboxAction.objects.select_for_update().filter(pk=pk, state=InboxState.PARKED).first()
            if row is None:
                continue  # resolved meanwhile
            waited_for_enrolment = row.waiting_for == WaitingFor.ENROLMENT
            code = codes.ENROLMENT_NOT_RECEIVED if waited_for_enrolment else codes.MODEL_NOT_REGISTERED
            finalize(row, results.rejected(code), now)
            expired += 1
    if expired:
        log.info("expiry.done", extra={"count": expired})
    return expired


def _unwrap_with(provider: KeyProvider) -> envelope.Unwrap:
    """identity-protocols' unwrap callback over the key provider: a content key the key can't unwrap is
    `UnwrapError`, so `DECRYPT_FAILED`. A key-service failure propagates, to be retried or failed."""

    def unwrap(kid: str, encrypted_key: bytes) -> bytes:
        try:
            return provider.decrypt_content_key(kid, encrypted_key)
        except DecryptFailed:
            raise envelope.UnwrapError() from None

    return unwrap


def finalize(row: InboxAction, final: Final, now: datetime) -> None:
    """Answer the action: keep its result, drop its envelope, log it, and queue the result.

    The vault log names the action by its envelope's digest, and by its action ID and vault key only
    once they have passed the ID loop (the row then names its Application), since the log can't be
    deleted."""
    result = results.result_object(row.action_id, row.action_type, row.vault_key, final, now)
    row.state = InboxState.FINAL
    row.waiting_for = None
    row.envelope = None
    row.status, row.code, row.result, row.processed_at = final.status, final.code, result, now
    row.save()
    ids_passed = row.application_id is not None
    LogEvent.objects.create(
        vault=row.vault,
        kind=LogEvent.Kind.ACTION,
        action_type=row.action_type,
        actor_kind=LogEvent.ActorKind.UAID,
        actor_ref=row.submitter_uaid,
        action_id=row.action_id if ids_passed else None,
        vault_key=row.vault_key if ids_passed else None,
        envelope_sha256=row.envelope_sha256,
        case_id=row.case_id,
        code=final.code,
    )
    sending.queue(outbox.action_result(row.action_id, result))
    status = {"status": final.status, **({"code": final.code} if final.code else {})}
    log.info("action.rejected" if final.code else "action.processed", extra=_ids(row, **status))


def _park(row: InboxAction, park: Park) -> None:
    row.state, row.waiting_for = InboxState.PARKED, park.waiting_for
    row.save()
    log.info("action.parked", extra=_ids(row, status=park.waiting_for))


def _retry(row: InboxAction, code: str, now: datetime) -> None:
    row.last_error_code = code
    if row.state == InboxState.PARKED:
        # A parked verify its enrolment couldn't score now: back to the queue, to be retried.
        row.state, row.waiting_for = InboxState.RECEIVED, None
        row.next_attempt_at = now + attempts.backoff(row.attempts + 1)
    row.save(update_fields=["last_error_code", "state", "waiting_for", "next_attempt_at"])


def _ids(row: InboxAction, **extra) -> dict:
    vault_id = row.vault.vault_id if row.vault_id else None
    return {
        **logs.checked(action_id=row.action_id, type=row.action_type, vault_id=vault_id),
        **logs.checked(**extra),
    }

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
2. **Acts:** enrolling, verifying and deleting come in the next change. Until then, an action that
   passes every check is answered `error`.
3. **Answers** in the same transaction: the result is kept on the row, the envelope is dropped, the
   vault-log entry is written, and the result is queued for the outbox (`worker.sending`).

Steps 1 to 3 run in one savepoint, so a failure anywhere in them, answering included, leaves the row
as it was. The failure is then retried or answered `error` (`attempts.classify`).
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime

from django.db import transaction
from identity_protocols import envelope, records
from identity_protocols import ids as protocol_ids
from identity_protocols.actions import ActionType
from identity_protocols.errors import Code, ProtocolError

from identity_vault import logs, outbox
from identity_vault.core.models import (
    Application,
    InboxAction,
    InboxState,
    KeyRecord,
    LogEvent,
    RegisteredModel,
    Vault,
)
from identity_vault.keys import DecryptFailed, KeyProvider
from identity_vault.worker import attempts, codes, results, sending
from identity_vault.worker.context import Context
from identity_vault.worker.results import Final

log = logging.getLogger("identity_vault.actions")
logs.register_events("action.processed", "action.rejected", "action.failed", "action.retry")


@dataclass(frozen=True)
class Checked:
    """An action that passed every check, with what acting on it needs."""

    vault: Vault
    header: dict
    model: RegisteredModel | None  # None for a delete, or until the model is registered (V2)
    record: dict = field(repr=False)
    plaintext: bytes = field(repr=False)


@dataclass(frozen=True)
class Outcome:
    answer: Final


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
    return Outcome(results.failed())  # enrolling, verifying and deleting come in the next change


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


def _answer(row: InboxAction, outcome: Outcome, ctx: Context, now: datetime) -> None:
    finalize(row, outcome.answer, now)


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


def _retry(row: InboxAction, code: str, now: datetime) -> None:
    row.last_error_code = code
    row.save(update_fields=["last_error_code"])


def _ids(row: InboxAction, **extra) -> dict:
    vault_id = row.vault.vault_id if row.vault_id else None
    return {
        **logs.checked(action_id=row.action_id, type=row.action_type, vault_id=vault_id),
        **logs.checked(**extra),
    }

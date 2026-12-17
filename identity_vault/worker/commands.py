"""Processing PersonalID's commands, once each by `command_id`, each answered by one `command_result`
(07 §6.2-§6.3; D47 item 10c). The worker processes due commands before actions in each pass (D51),
so an Application's `register_application` is usually in before its first action.

- **`create_vault`** (D51 caps it): over the daily number of new vaults, `RATE_LIMITED`, flagged
  for V3. Otherwise it creates the vault's keys, or finds them (V1b), records its Applications and
  their ID schemes, and publishes the transport key, then answers `{"kid"}`. The key goes out before
  the answer, both after the commit (04 V1c).
- **`register_application`** records one more Application on an existing vault. An Application
  already on another vault is `ARGS_INVALID`. ID schemes from an older command never replace newer
  ones, since the inbox doesn't keep order.
- **`rotate_transport_key`** retires the key as of PersonalID's `retired_at` and publishes `t<n+1>`,
  at most once per vault per 24 hours, since each creates a KMS key; another is `RATE_LIMITED`,
  flagged for V3 (D51).
- **`delete_entry`** is an admin delete (V1d; D47): as a device delete, with no case check, never
  held by the delete rate limit and not counted by it. With no entry it pre-tombstones the key. It
  answers `{"tombstoned": true, "pre_tombstoned": …}`, the latter true when the key is pre-tombstoned
  afterwards. An Application the vault doesn't have is `APPLICATION_UNKNOWN`, and a vault key whose
  scheme that Application doesn't allow is `ARGS_INVALID`.
- **`register_model`** belongs to V2; until then it is `error` (D51).
- A command whose arguments or issuer the vault refuses was marked at intake: `ARGS_INVALID`.

Every command gets a vault-log entry naming who issued it (R8): a PersonalID admin or an identity
client, by PersonalID's primary key.

A command that fails is retried or answered `error` by the same policy as an action
(`attempts.classify`), with its answer inside the same savepoint as its work.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.db import transaction
from identity_protocols import ids as protocol_ids

from identity_vault import logs, outbox
from identity_vault.core.models import Application, Entry, InboxCommand, InboxState, LogEvent, Vault
from identity_vault.core.vault_keys import (
    RotationLimited,
    TransportKeyUnknown,
    create_vault_keys,
    rotate_transport_key,
    transport_key_message,
)
from identity_vault.worker import attempts, codes, deletes, locks, sending
from identity_vault.worker.context import Context

log = logging.getLogger("identity_vault.commands")
logs.register_events("command.processed", "command.retry", "command.failed", "vault.cap_reached")

LATER_UNITS = frozenset({"register_model"})  # V2's (D51)
NEW_VAULT_WINDOW = timedelta(hours=24)


@dataclass(frozen=True)
class Answer:
    status: str
    code: str | None = None
    result: dict | None = field(default=None, repr=False)


def rejected(code: str) -> Answer:
    return Answer(status="rejected", code=code)


def process_next(ctx: Context) -> bool:
    pk = attempts.claim(InboxCommand, ctx.now(), ("issued_at", "pk"))
    if pk is None:
        return False
    process(pk, ctx)
    return True


def process(pk: int, ctx: Context) -> None:
    now = ctx.now()
    with transaction.atomic():
        row = InboxCommand.objects.select_for_update().get(pk=pk)
        if row.state != InboxState.RECEIVED:
            return
        try:
            with transaction.atomic():
                _finish(row, _run(row, ctx, now), now)
        except Exception as error:  # noqa: BLE001 - every failure is classified: retried, or answered `error`
            failure = attempts.classify(error, row, now)
            row.refresh_from_db()  # the savepoint rolled back; the object may hold the failed attempt's state
            row.last_error_code = failure.code
            if failure.retry:
                row.save(update_fields=["last_error_code"])
                log.warning(
                    "command.retry", extra=_ids(row, error_code=failure.code, attempt=row.attempts), exc_info=error
                )
            else:
                log.error("command.failed", extra=_ids(row, error_code=failure.code), exc_info=error)
                _finish(row, Answer(status="error"), now)


def _run(row: InboxCommand, ctx: Context, now: datetime) -> Answer:
    if row.intake_code:
        return rejected(row.intake_code)
    if row.command in LATER_UNITS:
        return Answer(status="error")  # until V2 (D51)
    handler = {
        "create_vault": _create_vault,
        "register_application": _register_application,
        "rotate_transport_key": _rotate_transport_key,
        "delete_entry": _delete_entry,
    }.get(row.command)
    if handler is None:
        return rejected(codes.ARGS_INVALID)
    return handler(row, row.message["args"], ctx, now)


def _create_vault(row: InboxCommand, args: dict, ctx: Context, now: datetime) -> Answer:
    vault_id = args["vault_id"]
    locks.lock_new_vaults()
    if not Vault.objects.filter(vault_id=vault_id).exists():
        created = Vault.objects.filter(created_at__gt=now - NEW_VAULT_WINDOW).count()
        if created >= ctx.limits.new_vaults_per_day:
            log.warning("vault.cap_reached", extra={"count": created, **logs.checked(vault_id=vault_id)})
            return rejected(codes.RATE_LIMITED)
    applications = args["applications"]
    if _on_another_vault([a["application_id"] for a in applications], vault_id):
        return rejected(codes.ARGS_INVALID)
    key = create_vault_keys(vault_id, ctx.provider, now=now)
    vault = Vault.objects.get(vault_id=vault_id)
    for application in applications:
        _record_application(vault, application["application_id"], application["id_schemes"], row)
    sending.queue(transport_key_message(key, str(row.command_id), now))
    return Answer(status="ok", result={"kid": key.kid})


def _register_application(row: InboxCommand, args: dict, ctx: Context, now: datetime) -> Answer:
    vault = Vault.objects.filter(vault_id=args["vault_id"]).first()
    if vault is None:
        return rejected(codes.VAULT_UNKNOWN)
    if _on_another_vault([args["application_id"]], vault.vault_id):
        return rejected(codes.ARGS_INVALID)
    _record_application(vault, args["application_id"], args["id_schemes"], row)
    return Answer(status="ok", result={})


def _rotate_transport_key(row: InboxCommand, args: dict, ctx: Context, now: datetime) -> Answer:
    try:
        retired, key = rotate_transport_key(
            args["vault_id"], args["kid"], outbox.parse_timestamp(args["retired_at"]), ctx.provider, now=now
        )
    except Vault.DoesNotExist:
        return rejected(codes.VAULT_UNKNOWN)
    except TransportKeyUnknown:
        return rejected(codes.KEY_UNKNOWN)
    except RotationLimited:
        return rejected(codes.RATE_LIMITED)
    sending.queue(transport_key_message(key, str(row.command_id), now))
    return Answer(status="ok", result={"retired_kid": retired.kid, "new_kid": key.kid})


def _delete_entry(row: InboxCommand, args: dict, ctx: Context, now: datetime) -> Answer:
    vault = Vault.objects.filter(vault_id=args["vault_id"]).first()
    if vault is None:
        return rejected(codes.VAULT_UNKNOWN)
    application = Application.objects.filter(vault=vault, application_id=args["application_id"]).first()
    if application is None:
        return rejected(codes.APPLICATION_UNKNOWN)
    vault_key = args["vault_key"]
    try:
        protocol_ids.parse_id(vault_key, application.id_schemes)
    except protocol_ids.IdError:
        return rejected(codes.ARGS_INVALID)
    locks.lock_vault_key(vault.vault_id, vault_key)
    entry = Entry.objects.filter(vault=vault, vault_key=vault_key).first()
    deletion = deletes.take_effect(deletes.Delete.admin(vault, vault_key, args["reason"], now, row), entry, ctx.limits)
    return Answer(status="ok", result={"tombstoned": True, "pre_tombstoned": deletion.pre_tombstoned})


def _on_another_vault(application_ids: list[str], vault_id: str) -> bool:
    return Application.objects.filter(application_id__in=application_ids).exclude(vault__vault_id=vault_id).exists()


def _record_application(vault: Vault, application_id: str, id_schemes: list[str], row: InboxCommand) -> None:
    existing = Application.objects.select_for_update().filter(application_id=application_id).first()
    if existing is None:
        Application.objects.create(
            vault=vault,
            application_id=application_id,
            id_schemes=id_schemes,
            schemes_issued_at=row.issued_at,
            created_by_command_id=row.command_id,
        )
    elif row.issued_at >= existing.schemes_issued_at:
        existing.id_schemes, existing.schemes_issued_at = id_schemes, row.issued_at
        existing.save(update_fields=["id_schemes", "schemes_issued_at"])


def _finish(row: InboxCommand, answer: Answer, now: datetime) -> None:
    """Answer the command: keep the `command_result` sent, log it, and queue it."""
    message = outbox.command_result(str(row.command_id), row.command, answer.status, answer.code, now, answer.result)
    row.state = InboxState.FINAL
    row.status, row.code, row.result, row.processed_at = answer.status, answer.code, message, now
    row.save()
    LogEvent.objects.create(
        vault=_named_vault(row),
        kind=LogEvent.Kind.COMMAND,
        actor_kind=row.issued_by_kind,
        actor_ref=row.issued_by_ref,
        command_id=row.command_id,
        code=answer.code,
    )
    sending.queue(message)
    log.info(
        "command.processed", extra=_ids(row, status=answer.status, **({"code": answer.code} if answer.code else {}))
    )


def _named_vault(row: InboxCommand) -> Vault | None:
    """The vault the command's arguments name, if the vault has it: every command but an unknown one
    names one."""
    args = row.message.get("args")
    vault_id = args.get("vault_id") if isinstance(args, dict) else None
    return Vault.objects.filter(vault_id=vault_id).first() if isinstance(vault_id, str) else None


def _ids(row: InboxCommand, **extra) -> dict:
    return {**logs.checked(command_id=str(row.command_id), command=row.command), **logs.checked(**extra)}

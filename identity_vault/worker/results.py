"""An action's result (05 §6), and which codes V3 reports as flagged.

A result names the action's type and vault key when the vault could read them: from the header it
checked, or, when the header failed its checks, from what the header says, if those two values are
well formed. That way PersonalID's ledger, and a reader of the result, still see which action and key
were refused.
"""

import base64
from dataclasses import dataclass, field
from datetime import datetime

from identity_protocols import encoding, resources
from identity_protocols.actions import ActionType
from identity_protocols.ids import passes_step1

from identity_vault.outbox import timestamp

# The codes V3 reports as flagged: those identity-protocols marks so among the vault's (05 §7.2).
FLAGGED_CODES = frozenset(
    entry["code"]
    for section in ("processing", "vault_recheck", "vault_inbox")
    for entry in resources.constant("codes")[section]["codes"]
    if entry.get("flagged")
)


@dataclass(frozen=True)
class Final:
    """How an action ends: `ok` with its type's body, `rejected` with a code, or `error`."""

    status: str
    code: str | None = None
    body: dict | None = field(default=None, repr=False)
    model_sha256: str | None = None


def rejected(code: str) -> Final:
    return Final(status="rejected", code=str(code))


def failed() -> Final:
    """A permanent failure after the vault's own retries (05 §6): `error`, with no code."""
    return Final(status="error")


def ok(body: dict, model_sha256: str | None = None) -> Final:
    return Final(status="ok", body=body, model_sha256=model_sha256)


def result_object(
    action_id: str, action_type: str | None, vault_key: str | None, final: Final, processed_at: datetime
) -> dict:
    result = {
        "ver": 1,
        "action_id": action_id,
        "type": action_type,
        "vault_key": vault_key,
        "status": final.status,
        "code": final.code,
        "processed_at": timestamp(processed_at),
    }
    if final.model_sha256 is not None:
        result["model_sha256"] = final.model_sha256
    if final.body is not None:
        result[action_type] = final.body
    return result


def header_echo(compact: str) -> tuple[str | None, str | None]:
    """The type and vault key an envelope's header names, each only if it is well formed, for a result
    whose envelope failed its checks. Never raises."""
    try:
        protected = compact.split(".", 1)[0]
        header = encoding.loads(base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)))
    except (ValueError, AttributeError):
        return None, None
    if not isinstance(header, dict):
        return None, None
    action_type, vault_key = header.get("type"), header.get("vault_key")
    known_type = isinstance(action_type, str) and action_type in {t.value for t in ActionType}
    return (
        action_type if known_type else None,
        vault_key if isinstance(vault_key, str) and passes_step1(vault_key) else None,
    )

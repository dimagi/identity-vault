"""The codes the worker answers with that identity-protocols' library doesn't raise itself: 05 §7.2's
processing codes and 07 §6.2's command codes. Each is checked against the protocol's `codes.json` on
import, so a code can't drift from what PersonalID knows."""

from identity_protocols import resources

_LISTED = {
    entry["code"]
    for section in resources.constant("codes").values()
    if isinstance(section, dict)
    for entry in section.get("codes", [])
}


def _listed(code: str) -> str:
    if code not in _LISTED:
        raise RuntimeError("a code identity-protocols doesn't list")
    return code


# Processing (05 §7.2)
APPLICATION_MISMATCH = _listed("APPLICATION_MISMATCH")
KEY_RETIRED = _listed("KEY_RETIRED")
VAULT_KEY_EXISTS = _listed("VAULT_KEY_EXISTS")
ENTRY_WITHDRAWN = _listed("ENTRY_WITHDRAWN")
CASE_MISMATCH = _listed("CASE_MISMATCH")
ENROLMENT_NOT_RECEIVED = _listed("ENROLMENT_NOT_RECEIVED")
MODEL_NOT_REGISTERED = _listed("MODEL_NOT_REGISTERED")
RATE_LIMITED = _listed("RATE_LIMITED")

# Commands (07 §6.2)
VAULT_UNKNOWN = _listed("VAULT_UNKNOWN")
ARGS_INVALID = _listed("ARGS_INVALID")
APPLICATION_UNKNOWN = _listed("APPLICATION_UNKNOWN")
KEY_UNKNOWN = _listed("KEY_UNKNOWN")

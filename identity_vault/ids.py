"""Every identifier format the vault handles, defined once (05 §1).

The log allow-list (`logs.py`), the key provider (`keys/`) and the database constraints
(`core/models.py`) all check against these, so they can't drift apart. Each format is a bare
pattern, with no anchors:

- Python callers use `fullmatch`, which needs no anchors and doesn't accept a trailing newline the
  way `re.match(r"^...$")` would;
- the database constraints anchor them as `^...$`, which in PostgreSQL's regular expressions matches
  only at the very end of the value.

Composite IDs (action IDs and vault keys) are matched against the one scheme that exists, `uk-1`,
not against the generic grammar. That is what makes them useful in the log allow-list: a hex-encoded
key or a stray vector can't pass as an ID. A new scheme adds its pattern here (05 §1.3).
"""

import re

CROCKFORD = "[0-9a-hjkmnp-tv-z]"
UAID = rf"{CROCKFORD}{{10}}"
VAULT_ID = rf"vlt_{CROCKFORD}{{26}}"
APPLICATION_ID = rf"app_{CROCKFORD}{{26}}"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
UUID4 = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
# Scheme `uk-1` (05 §1.2): `uk-1-<uaid>-<uuid4>`, 52 characters.
COMPOSITE_ID = rf"uk-1-{UAID}-{UUID4}"
# 05 §1.1: `<vault_id>:t<n>` (transport) or `<vault_id>:r<n>` (at rest), n from 1, no leading zeros.
KEY_NUMBER = r"[1-9][0-9]{0,5}"
KID = rf"(?P<vault_id>{VAULT_ID}):(?P<kind>[tr])(?P<number>{KEY_NUMBER})"
SHA256_HEX = r"[0-9a-f]{64}"
# An AWS service's error code (`ThrottlingException`), or `connection` for an unreachable service.
SERVICE_ERROR_CODE = r"[A-Za-z][A-Za-z0-9.]{0,63}"
MODALITY = r"palm"


def matches(pattern: str, value: object) -> bool:
    """True if `value` is a string that is entirely `pattern`."""
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def db_pattern(pattern: str) -> str:
    """The pattern anchored for a PostgreSQL `~` check constraint (named groups removed)."""
    return "^" + re.sub(r"\(\?P<[a-z_]+>", "(", pattern) + "$"

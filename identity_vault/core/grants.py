"""What each of the vault's database logins may do (04 I1a; 08 §5.1).

The migration login owns every table, so it isn't listed: the vault log's append-only triggers bind
every login but the owner, which could disable them (04 I1a). The two others:

- **The worker's login** reads and writes the tables it works on, and no more. On the vault log it
  may only add rows and mark them copied (`shipped_at`). It only reads operator decisions, so it can't
  forge one, and records carrying each out in `core_decisionrun`. It deletes only two kinds of row:
  outgoing messages the outbox has taken, and an undone pre-tombstone's entry.
- **The operator's login** only records decisions and their vault-log entries (`vault_request_drain`,
  `vault_release_held`, `vault_undo_delete`). It may read back only the columns its own inserts
  return, since Django sends `INSERT … RETURNING` for the primary key and every column with a
  database default, and PostgreSQL refuses `RETURNING` without `SELECT` on them. It reads nothing
  else.

`statements` gives the GRANTs that I1a's setup task runs. The tests run the worker and the operator's
commands under them (`tests/test_grants.py`). `WORKER_REFUSED` is what the worker's login must never
hold, which `vault_selfcheck --worker` checks a deployed worker's login against.
"""

import re

WORKER = {
    "django_migrations": ("SELECT",),  # `vault_selfcheck`'s migration check
    "core_vault": ("SELECT", "INSERT", "UPDATE"),
    "core_keyrecord": ("SELECT", "INSERT", "UPDATE"),
    "core_entry": ("SELECT", "INSERT", "UPDATE", "DELETE"),  # DELETE: an undone pre-tombstone is removed
    "core_application": ("SELECT", "INSERT", "UPDATE"),
    "core_registeredmodel": ("SELECT",),
    "core_inboxaction": ("SELECT", "INSERT", "UPDATE"),
    "core_inboxcommand": ("SELECT", "INSERT", "UPDATE"),
    "core_flagnotice": ("SELECT", "INSERT"),
    "core_deletion": ("SELECT", "INSERT", "UPDATE"),
    # UPDATE only because a sender locks each message (`SELECT … FOR UPDATE`), which PostgreSQL allows
    # only with it; the worker never changes one.
    "core_outgoingmessage": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "core_logevent": ("SELECT", "INSERT", "UPDATE (shipped_at)"),
    "core_operatordecision": ("SELECT",),
    "core_decisionrun": ("SELECT", "INSERT", "UPDATE"),
}

# What the worker's login must never hold, on any column: writing a decision would let it forge one,
# and deleting from or truncating the vault log, or adding a trigger to it, would let it lose one.
WORKER_REFUSED = (
    ("core_operatordecision", ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "TRIGGER")),
    ("core_logevent", ("DELETE", "TRUNCATE", "TRIGGER")),
)

OPERATOR = {
    "core_operatordecision": ("INSERT", "SELECT (id, requested_at)"),
    "core_logevent": ("INSERT", "SELECT (id, occurred_at)"),
}

_ROLE = re.compile(r"[a-z][a-z0-9_]{0,62}")


def statements(grants: dict[str, tuple[str, ...]], role: str) -> list[str]:
    """The GRANT statements giving `role` the `grants` (`WORKER` or `OPERATOR`)."""
    if not _ROLE.fullmatch(role):
        raise ValueError("invalid role name")
    return [f"GRANT {', '.join(privileges)} ON {table} TO {role}" for table, privileges in grants.items()]

"""Locks that serialise the worker's work across processes, held until the transaction ends.

They are PostgreSQL advisory locks rather than row locks, because what they guard may not have a row
yet: a vault key with no entry, or the count of vaults created today.

- `lock_vault_key`: all work on one vault key, one transaction at a time (04 V1c). An enrolment and a
  verify of the same key, racing on two workers, are then handled in turn: the verify either parks
  and is resumed by the enrolment, or sees the entry and is scored.
- `lock_new_vaults`: `create_vault`'s count of new vaults and its creation, one at a time, so the daily
  cap holds (D51).

Lock order, wherever more than one is taken: the inbox row being processed, then the vault key's lock,
then that key's parked rows, each as it is reached. Expiry takes the vault key's lock before its row.

Two vault keys can share a lock only by a hash collision, which costs a little waiting, nothing else.
"""

import hashlib

from django.db import connection

# Advisory-lock namespaces (the first of the two keys), so these never collide with other locks.
_VAULT_KEY = 0x564B  # "VK"
_NEW_VAULTS = 0x4E56  # "NV"


def lock_vault_key(vault_id: str, vault_key: str) -> None:
    digest = hashlib.sha256(f"{vault_id}:{vault_key}".encode("ascii")).digest()
    _lock(_VAULT_KEY, int.from_bytes(digest[:4], "big", signed=True))


def lock_new_vaults() -> None:
    _lock(_NEW_VAULTS, 0)


def _lock(namespace: int, key: int) -> None:
    if not connection.in_atomic_block:
        raise RuntimeError("a transaction lock needs a transaction")
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", [namespace, key])

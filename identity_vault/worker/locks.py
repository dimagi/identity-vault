"""Locks that serialise the worker's work across processes, held until the transaction ends.

They are PostgreSQL advisory locks rather than row locks, because what they guard may not have a row
yet: a vault key with no entry, the count of vaults created today, or a submitter's count of deletes.

- `lock_vault_key`: all work on one vault key, one transaction at a time (04 V1c). An enrolment and a
  verify of the same key, racing on two workers, are then handled in turn: the verify either parks
  and is resumed by the enrolment, or sees the entry and is scored.
- `lock_new_vaults`: `create_vault`'s count of new vaults and its creation, one at a time, so the daily
  cap holds (D51).
- `lock_submitter_deletes`: a submitter's device deletes in one vault, counted and made one at a
  time, so the delete rate limit holds (D53) even for deletes of different keys on two workers.
- `drain_lock`: one dead-letter drain at a time. It is held by the database session rather than a
  transaction, since a drain commits as it goes, and a worker that dies releases it with its
  connection.

Lock order, wherever more than one is taken:
- processing an inbox row: the row, then the vault key's lock, then the submitter's delete lock (a
  device delete only), then the key's parked rows, each as it is reached;
- expiry and the purge: the vault key's lock, then the row;
- carrying out an operator decision: its `DecisionRun` claim, then the vault key's lock, then the
  delete's row, its entry, and its held inbox row. That reverses the inbox's row-then-key order, and
  is safe only because a held row is never processed as an inbox row: claiming takes `received` rows
  only.
Nothing takes a vault key's lock while holding a submitter's delete lock.

Two vault keys can share a lock only by a hash collision, which costs a little waiting, nothing else.
"""

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager

from django.db import connection

# Advisory-lock namespaces (the first of the two keys), so these never collide with other locks.
_VAULT_KEY = 0x564B  # "VK"
_NEW_VAULTS = 0x4E56  # "NV"
_SUBMITTER_DELETES = 0x5344  # "SD"
_DRAIN = 0x444C  # "DL"


def lock_vault_key(vault_id: str, vault_key: str) -> None:
    digest = hashlib.sha256(f"{vault_id}:{vault_key}".encode("ascii")).digest()
    _lock(_VAULT_KEY, int.from_bytes(digest[:4], "big", signed=True))


def lock_new_vaults() -> None:
    _lock(_NEW_VAULTS, 0)


def lock_submitter_deletes(vault_id: str, submitter_uaid: str) -> None:
    digest = hashlib.sha256(f"{vault_id}:{submitter_uaid}".encode("ascii")).digest()
    _lock(_SUBMITTER_DELETES, int.from_bytes(digest[:4], "big", signed=True))


def _lock(namespace: int, key: int) -> None:
    if not connection.in_atomic_block:
        raise RuntimeError("a transaction lock needs a transaction")
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", [namespace, key])


@contextmanager
def drain_lock() -> Iterator[bool]:
    """Yields whether this worker holds the drain's lock; another worker may hold it already."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s, %s)", [_DRAIN, 0])
        held = cursor.fetchone()[0]
    try:
        yield held
    finally:
        if held:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(%s, %s)", [_DRAIN, 0])

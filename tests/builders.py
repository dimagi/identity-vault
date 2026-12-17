"""Inbox messages and vault state for tests, taken from identity-protocols' scenario vectors, so the
tests use the protocol's own messages, envelopes and test key."""

import copy
import functools
import json
import uuid

import identity_protocols_vectors as vectors


@functools.cache
def _scenarios() -> dict[str, dict]:
    return {v["id"]: v for v in vectors.select(kind="scenario", party="vault")}


def scenario(vector_id: str) -> dict:
    return copy.deepcopy(_scenarios()[vector_id])


def delivered(vector_id: str, step: int = 0) -> dict:
    """The inbox message a scenario vector delivers at `step`."""
    return scenario(vector_id)["steps"][step]["deliver"]


def body(message: dict) -> str:
    return json.dumps(message)


def command(name: str, args: dict, *, kind: str = "personalid_admin", ref: str = "1", **overrides) -> dict:
    message = {
        "ver": 1,
        "type": "command",
        "command_id": str(uuid.uuid4()),
        "command": name,
        "issued_at": "2027-01-15T09:01:00.000Z",
        "issued_by": {"kind": kind, "ref": ref},
        "args": args,
    }
    return {**message, **overrides}

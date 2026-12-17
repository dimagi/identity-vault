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


def seed_vault(vector: dict, provider, now=None):
    """The vault as a scenario vector's `inputs.vault` describes it: its transport key (the vectors'
    TEST-ONLY key, imported into a local provider), its at-rest key, its Applications and its models."""
    from identity_protocols.encoding import b64url_decode

    from identity_vault.core.models import Application, RegisteredModel, Vault
    from identity_vault.core.vault_keys import create_vault_keys

    inputs = vector["inputs"]["vault"]
    test_keys = vectors.transport_test_keys()["keys"]
    for key in inputs["transport_keys"]:
        if not key["kid"].endswith(":t1"):
            raise AssertionError("the runner seeds a vault's first transport key only")
        provider.import_transport_key(key["kid"], b64url_decode(test_keys[key["key"]]["private_key_pkcs8"]))
    create_vault_keys(inputs["vault_id"], provider, now=now)
    vault = Vault.objects.get(vault_id=inputs["vault_id"])
    for application in inputs["applications"]:
        Application.objects.create(
            vault=vault,
            application_id=application["application_id"],
            id_schemes=application["id_schemes"],
            schemes_issued_at="2000-01-01T00:00:00Z",
            created_by_command_id=uuid.uuid4(),
        )
    for model in inputs["models"]:
        RegisteredModel.objects.create(vault=vault, **model)
    return vault


def create_log_bucket(settings):
    """The vault log's bucket in moto, as `vault_selfcheck --setup-local` creates it; inside `mock_aws`."""
    from identity_vault import aws

    s3 = aws.client("s3")
    s3.create_bucket(
        Bucket=settings.VAULT.log_bucket,
        CreateBucketConfiguration={"LocationConstraint": s3.meta.region_name},
        ObjectLockEnabledForBucket=True,
    )
    return s3


MESSAGE_ID = "6f1c1a5e-2c1f-4c6b-9a0e-3f0b8c6d7e21"


def at(text: str):
    from datetime import datetime

    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def run_step(vector: dict, step: int, provider, *, limits=None) -> list[dict]:
    """Run one step of a scenario vector as a worker pass does, without SQS: deliver its inbox
    message, if it has one, then do the pass's work on the database (`loop.process`). Returns the
    messages queued for the outbox."""
    from identity_vault.core.models import OutgoingMessage
    from identity_vault.worker import intake, loop
    from identity_vault.worker.context import Context

    event = vector["steps"][step]
    when = at(event["at"])
    before = set(OutgoingMessage.objects.values_list("pk", flat=True))
    ctx = Context(provider=provider, clock=lambda: when, **({"limits": limits} if limits else {}))
    if "deliver" in event:
        intake.ingest(body(event["deliver"]), message_id=MESSAGE_ID)
    loop.process(ctx)
    return [json.loads(m.body) for m in OutgoingMessage.objects.exclude(pk__in=before).order_by("pk")]


def _test_private_key():
    from cryptography.hazmat.primitives import serialization
    from identity_protocols.encoding import b64url_decode
    from identity_protocols_vectors import transport_test_keys

    key = transport_test_keys()["keys"]["test-transport"]
    return serialization.load_der_private_key(b64url_decode(key["private_key_pkcs8"]), password=None)


def plaintext_of(message: dict) -> bytes:
    """An inbox action's record, opened with the vectors' TEST-ONLY key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from identity_protocols import envelope

    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    private = _test_private_key()
    return envelope.open_envelope(message["envelope"], lambda kid, key: private.decrypt(key, oaep)).plaintext


def resealed(vector_id: str, step: int = 0, *, plaintext: bytes | None = None, **header) -> dict:
    """A scenario vector's inbox action, sealed again under the vectors' TEST-ONLY key with `header`'s
    values changed, and `plaintext` as its record (or the original record). Its `action_id` and
    `envelope_sha256` follow the new envelope, so intake takes it as PersonalID would send it."""
    from identity_protocols import envelope

    message = delivered(vector_id, step)
    plaintext = plaintext if plaintext is not None else plaintext_of(message)
    new_header = {**envelope.parse_header(message["envelope"]).header, **header}
    compact = envelope.seal(new_header, plaintext, _test_private_key().public_key())
    digest = envelope.envelope_sha256(compact)
    return {**message, "action_id": new_header["action_id"], "envelope": compact, "envelope_sha256": digest}


def waiting_for_an_advisory_lock(timeout: float = 5) -> bool:
    """Whether some session is waiting for an advisory lock, within `timeout` seconds."""
    import time

    from django.db import connection

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            if cursor.fetchone()[0]:
                return True
        time.sleep(0.05)
    return False

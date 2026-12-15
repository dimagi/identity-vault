"""Checks that this vault process can reach everything it needs, and that its keys work.

Run at the end of `docker compose up` (V1a's "compose starts"), and usable in a deployed task. It
checks, logging one event per check and nothing else:

- **database:** reachable, with every migration applied;
- **queues:** the inbox and outbox exist;
- **log bucket:** it exists, with object lock enabled;
- **keys:** a throwaway local vault's keys round-trip. A content key sealed with KMS's OAEP
  parameters unwraps; a data key unwraps only under its own encryption context. Local only: in a
  deployed vault this check belongs to V1b, against KMS.

With `--setup-local` (local only) it first creates the queues and the bucket in the moto server.
"""

import logging
import secrets
import sys

import boto3
from botocore.config import Config
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from identity_vault.keys import DecryptFailed, encryption_context, get_provider
from identity_vault.keys.local import KMS_RSAES_OAEP_SHA_256

log = logging.getLogger("identity_vault.selfcheck")

# A fixed, recognisable vault ID used only by this check, never by a real vault.
SELFCHECK_VAULT_ID = "vlt_" + "0" * 26
_AWS = Config(connect_timeout=2, read_timeout=5, retries={"max_attempts": 2})


class Command(BaseCommand):
    help = "Check the database, queues, log bucket and keys this vault process depends on."

    def add_arguments(self, parser):
        parser.add_argument("--setup-local", action="store_true", help="Create the moto queues and bucket first.")

    def handle(self, *args, setup_local: bool = False, **options):
        vault = settings.VAULT
        if setup_local and not vault.local:
            log.error("selfcheck.refused", extra={"check": "setup_local"})
            sys.exit(2)
        sqs = boto3.client("sqs", config=_AWS)
        s3 = boto3.client("s3", config=_AWS)
        if setup_local:
            _setup_local(sqs, s3, vault)

        checks = [
            ("database", _check_database),
            ("inbox_queue", lambda: _check_queue(sqs, vault.inbox_queue)),
            ("outbox_queue", lambda: _check_queue(sqs, vault.outbox_queue)),
            ("log_bucket", lambda: _check_bucket(s3, vault.log_bucket)),
        ]
        if vault.local:
            checks.append(("local_keys", _check_local_keys))

        failed = 0
        for name, check in checks:
            try:
                check()
            except Exception:
                failed += 1
                log.error("selfcheck.failed", extra={"check": name}, exc_info=True)
            else:
                log.info("selfcheck.ok", extra={"check": name})
        log.info("selfcheck.done", extra={"count": failed, "status": "failed" if failed else "ok"})
        if failed:
            sys.exit(1)


def _setup_local(sqs, s3, vault) -> None:
    for name in (vault.inbox_queue, vault.outbox_queue):
        sqs.create_queue(QueueName=name)
    existing = {bucket["Name"] for bucket in s3.list_buckets().get("Buckets", [])}
    if vault.log_bucket not in existing:
        s3.create_bucket(
            Bucket=vault.log_bucket,
            CreateBucketConfiguration={"LocationConstraint": s3.meta.region_name},
            ObjectLockEnabledForBucket=True,
        )
    log.info("selfcheck.local_setup", extra={"status": "ok"})


def _check_database() -> None:
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    executor = MigrationExecutor(connection)
    unapplied = executor.migration_plan(executor.loader.graph.leaf_nodes())
    if unapplied:
        log.error("selfcheck.migrations_pending", extra={"count": len(unapplied)})
        raise RuntimeError("migrations pending")


def _check_queue(sqs, name: str) -> None:
    sqs.get_queue_url(QueueName=name)


def _check_bucket(s3, name: str) -> None:
    lock = s3.get_object_lock_configuration(Bucket=name)["ObjectLockConfiguration"]
    if lock.get("ObjectLockEnabled") != "Enabled":
        raise RuntimeError("object lock off")


def _check_local_keys() -> None:
    provider = get_provider()
    ids = provider.create_vault_keys(SELFCHECK_VAULT_ID)

    content_key = secrets.token_bytes(32)
    public = serialization.load_der_public_key(provider.transport_public_key(ids.transport))
    if provider.decrypt_content_key(ids.transport, public.encrypt(content_key, KMS_RSAES_OAEP_SHA_256)) != content_key:
        raise RuntimeError("content key mismatch")

    context = encryption_context(SELFCHECK_VAULT_ID, "selfcheck")
    data_key = provider.generate_data_key(ids.at_rest, context)
    if provider.decrypt_data_key(ids.at_rest, data_key.wrapped, context) != data_key.plaintext:
        raise RuntimeError("data key mismatch")
    try:
        provider.decrypt_data_key(ids.at_rest, data_key.wrapped, encryption_context(SELFCHECK_VAULT_ID, "other"))
    except DecryptFailed:
        return
    raise RuntimeError("data key unwrapped under the wrong context")

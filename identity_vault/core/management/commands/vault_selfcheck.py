"""Checks that this vault process can reach everything it needs, and that its keys work.

Run at the end of `docker compose up` (V1a's "compose starts"), and usable in a deployed task. It
logs one `selfcheck.ok` or `selfcheck.failed` event per check, then `selfcheck.done`:

- **database:** reachable, with every migration applied;
- **database_logging:** PostgreSQL won't write statement text or row values into its own logs
  (`log_statement`, `log_min_error_statement`, `log_error_verbosity`; 08 §7);
- **queues:** the inbox, its dead-letter queue and the outbox exist;
- **log bucket:** it exists, with object lock enabled;
- **keys:** the fixed self-check vault's keys round-trip. A content key sealed with KMS's OAEP
  parameters unwraps, and a data key unwraps only under its own encryption context. With the local
  provider this always runs. With the kms provider it runs only with `--keys`: the first run creates
  two real KMS keys for the self-check vault, which is right for vault-staging (V1b's live check,
  run as the worker role once I1a exists) but not for every production start.

With `--worker`, run as the worker's database login, it also checks that login can't do what
`core.grants.WORKER_REFUSED` lists, on any column, nor change any vault-log column but `shipped_at`,
and that it neither owns a table nor can act as a role that does (04 I1a). The worker's deployed task
is to run it (I1b), since releases and undos rely on the worker's login being unable to write
operator decisions (04 V1d).

With `--setup-local` (local only) it first creates the queues and the bucket in the moto server. The
inbox gets I1a's redrive policy: a message received 5 times moves to its dead-letter queue (07 §6.1).
"""

import json
import logging
import secrets

from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from identity_vault import aws, logs
from identity_vault.core import grants
from identity_vault.keys import KMS_RSAES_OAEP_SHA_256, DecryptFailed, encryption_context, get_provider

log = logging.getLogger("identity_vault.selfcheck")
logs.register_events(
    "selfcheck.ok",
    "selfcheck.failed",
    "selfcheck.done",
    "selfcheck.refused",
    "selfcheck.local_setup",
    "selfcheck.migrations_pending",
)

# A fixed, recognisable vault ID used only by this check, never by a real vault. Its keys persist
# (in the local key directory, or in KMS with `--keys`) and are reused on each run.
SELFCHECK_VAULT_ID = "vlt_" + "0" * 26
# I1a's redrive policy for the inbox (07 §6.1): after 5 receives, a message moves to the DLQ.
MAX_RECEIVE_COUNT = 5
EXIT_CHECK_FAILED = 1
EXIT_REFUSED = 2

# PostgreSQL settings that keep values out of its own logs, and the values they must have.
SAFE_DATABASE_LOGGING = {
    "log_statement": "none",
    "log_min_error_statement": "panic",
    "log_error_verbosity": "terse",
}


class SelfCheckFailed(Exception):
    """One check's failure, named by a fixed reason (never a value)."""


class Command(BaseCommand):
    help = "Check the database, queues, log bucket and keys this vault process depends on."

    def add_arguments(self, parser):
        parser.add_argument("--setup-local", action="store_true", help="Create the moto queues and bucket first.")
        parser.add_argument(
            "--keys", action="store_true", help="With the kms provider, round-trip the self-check vault's keys too."
        )
        parser.add_argument(
            "--worker", action="store_true", help="Run as the worker's login: check it can't write what it mustn't."
        )

    def handle(self, *args, setup_local: bool = False, keys: bool = False, worker: bool = False, **options):
        vault_config = settings.VAULT
        if setup_local and not vault_config.is_local:
            log.error("selfcheck.refused", extra={"check": "setup_local"})
            raise CommandError("setup refused outside local", returncode=EXIT_REFUSED)
        sqs_client = aws.client("sqs")
        s3_client = aws.client("s3")
        if setup_local:
            _setup_local(sqs_client, s3_client, vault_config)

        checks = [
            ("database", _check_database),
            ("database_logging", _check_database_logging),
            ("inbox_queue", lambda: _check_queue(sqs_client, vault_config.inbox_queue)),
            ("inbox_dlq_queue", lambda: _check_queue(sqs_client, vault_config.inbox_dlq_queue)),
            ("outbox_queue", lambda: _check_queue(sqs_client, vault_config.outbox_queue)),
            ("log_bucket", lambda: _check_bucket(s3_client, vault_config.log_bucket)),
        ]
        if vault_config.key_provider == "local" or keys:
            checks.append(("keys", lambda: _check_keys(vault_config)))
        if worker:
            checks.append(("worker_grants", _check_worker_grants))

        failures = 0
        for name, check in checks:
            try:
                check()
            except Exception as error:
                failures += 1
                # A key service or outbox failure carries the service's error code, which says why.
                code = getattr(error, "code", None)
                extra = {"check": name, **({"error_code": code} if isinstance(code, str) else {})}
                log.error("selfcheck.failed", extra=extra, exc_info=True)
            else:
                log.info("selfcheck.ok", extra={"check": name})
        log.info("selfcheck.done", extra={"count": failures, "status": "failed" if failures else "ok"})
        if failures:
            raise CommandError("self-check failed", returncode=EXIT_CHECK_FAILED)


def _setup_local(sqs_client, s3_client, vault_config) -> None:
    dlq_url = sqs_client.create_queue(QueueName=vault_config.inbox_dlq_queue)["QueueUrl"]
    dlq_arn = sqs_client.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": MAX_RECEIVE_COUNT})
    sqs_client.create_queue(QueueName=vault_config.inbox_queue, Attributes={"RedrivePolicy": redrive})
    sqs_client.create_queue(QueueName=vault_config.outbox_queue)
    existing = {bucket["Name"] for bucket in s3_client.list_buckets().get("Buckets", [])}
    if vault_config.log_bucket not in existing:
        s3_client.create_bucket(
            Bucket=vault_config.log_bucket,
            CreateBucketConfiguration={"LocationConstraint": s3_client.meta.region_name},
            ObjectLockEnabledForBucket=True,
        )
    log.info("selfcheck.local_setup", extra={"status": "ok"})


def _check_database() -> None:
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    executor = MigrationExecutor(connection)
    pending = executor.migration_plan(executor.loader.graph.leaf_nodes())
    if pending:
        log.error("selfcheck.migrations_pending", extra={"count": len(pending)})
        raise SelfCheckFailed("migrations pending")


def _check_database_logging() -> None:
    with connection.cursor() as cursor:
        for name, required in SAFE_DATABASE_LOGGING.items():
            cursor.execute("SELECT setting FROM pg_settings WHERE name = %s", [name])
            row = cursor.fetchone()
            if row is None or row[0] != required:
                raise SelfCheckFailed("database logging unsafe")


# What the worker's login must not be able to do, whatever else it was granted.
# Privileges that column grants can carry, which `has_table_privilege` doesn't see.
_COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


def _check_worker_grants() -> None:
    with connection.cursor() as cursor:
        # Owning a table, or being able to act as a role that does, could disable the log's triggers.
        cursor.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()"
            " AND pg_has_role(current_user, tableowner, 'MEMBER')"
        )
        if cursor.fetchone()[0]:
            raise SelfCheckFailed("worker owns tables")
        for table, privileges in grants.WORKER_REFUSED:
            for privilege in privileges:
                check = "has_any_column_privilege" if privilege in _COLUMN_PRIVILEGES else "has_table_privilege"
                cursor.execute(f"SELECT {check}(current_user, %s, %s)", [table, privilege])
                if cursor.fetchone()[0]:
                    raise SelfCheckFailed("worker over-granted")
        cursor.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'core_logevent'"
            " AND column_name <> 'shipped_at'"
            " AND has_column_privilege(current_user, 'core_logevent', column_name, 'UPDATE')"
        )
        if cursor.fetchone()[0]:
            raise SelfCheckFailed("worker over-granted")


def _check_queue(sqs_client, name: str) -> None:
    sqs_client.get_queue_url(QueueName=name)


def _check_bucket(s3_client, name: str) -> None:
    lock = s3_client.get_object_lock_configuration(Bucket=name)["ObjectLockConfiguration"]
    if lock.get("ObjectLockEnabled") != "Enabled":
        raise SelfCheckFailed("object lock off")


def _check_keys(vault_config) -> None:
    provider = get_provider(vault_config)
    key_ids = provider.create_vault_keys(SELFCHECK_VAULT_ID)

    content_key = secrets.token_bytes(32)
    public = serialization.load_der_public_key(provider.transport_public_key(key_ids.transport))
    sealed = public.encrypt(content_key, KMS_RSAES_OAEP_SHA_256)
    if provider.decrypt_content_key(key_ids.transport, sealed) != content_key:
        raise SelfCheckFailed("content key mismatch")

    context = encryption_context(SELFCHECK_VAULT_ID, "selfcheck")
    data_key = provider.generate_data_key(key_ids.at_rest, context)
    if provider.decrypt_data_key(key_ids.at_rest, data_key.wrapped, context) != data_key.plaintext:
        raise SelfCheckFailed("data key mismatch")
    wrong_context = encryption_context(SELFCHECK_VAULT_ID, "other")
    try:
        provider.decrypt_data_key(key_ids.at_rest, data_key.wrapped, wrong_context)
    except DecryptFailed:
        pass
    else:
        raise SelfCheckFailed("data key unwrapped under the wrong context")

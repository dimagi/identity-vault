"""`vault_selfcheck` against moto in-process and the compose database."""

import dataclasses
import json

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.management.commands import vault_selfcheck

pytestmark = pytest.mark.django_db

ALL_CHECKS = ["database", "database_logging", "inbox_queue", "inbox_dlq_queue", "outbox_queue", "log_bucket", "keys"]


@pytest.fixture
def local_vault(settings, tmp_path):
    settings.VAULT = dataclasses.replace(settings.VAULT, local_key_dir=tmp_path / "keys")
    with mock_aws():
        yield settings.VAULT


def check_results(captured_logs) -> dict[str, str]:
    return {r["check"]: r["event"] for r in captured_logs.records if "check" in r}


def test_setup_then_every_check_passes(local_vault, captured_logs):
    call_command("vault_selfcheck", setup_local=True)
    assert check_results(captured_logs) == dict.fromkeys(ALL_CHECKS, "selfcheck.ok")
    captured_logs.assert_clean()


def test_setup_gives_the_inbox_its_redrive_policy(local_vault):
    call_command("vault_selfcheck", setup_local=True)
    sqs = aws.client("sqs")
    inbox = sqs.get_queue_url(QueueName=local_vault.inbox_queue)["QueueUrl"]
    dlq = sqs.get_queue_url(QueueName=local_vault.inbox_dlq_queue)["QueueUrl"]
    policy = json.loads(
        sqs.get_queue_attributes(QueueUrl=inbox, AttributeNames=["RedrivePolicy"])["Attributes"]["RedrivePolicy"]
    )
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert policy == {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": vault_selfcheck.MAX_RECEIVE_COUNT}


def test_a_missing_bucket_fails_the_check(local_vault, captured_logs):
    for queue in (local_vault.inbox_queue, local_vault.inbox_dlq_queue, local_vault.outbox_queue):
        aws.client("sqs").create_queue(QueueName=queue)
    with pytest.raises(CommandError) as raised:
        call_command("vault_selfcheck")
    assert raised.value.returncode == vault_selfcheck.EXIT_CHECK_FAILED
    failed = [r for r in captured_logs.records if r["event"] == "selfcheck.failed"]
    assert [r["check"] for r in failed] == ["log_bucket"]
    assert failed[0]["exc_class"].startswith("botocore.")
    captured_logs.assert_clean()


def test_unsafe_database_logging_fails_the_check(local_vault, captured_logs, monkeypatch):
    monkeypatch.setitem(vault_selfcheck.SAFE_DATABASE_LOGGING, "log_statement", "all")
    with pytest.raises(CommandError):
        call_command("vault_selfcheck", setup_local=True)
    assert check_results(captured_logs)["database_logging"] == "selfcheck.failed"


def test_the_worker_grants_check_runs_only_when_asked(local_vault, captured_logs):
    """As the tables' owner, the compose login fails it: only the worker's own login passes."""
    call_command("vault_selfcheck", setup_local=True)
    assert "worker_grants" not in check_results(captured_logs)
    with pytest.raises(CommandError):
        call_command("vault_selfcheck", worker=True)
    assert check_results(captured_logs)["worker_grants"] == "selfcheck.failed"


def test_setup_is_refused_outside_local(local_vault, settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging")
    with pytest.raises(CommandError) as raised:
        call_command("vault_selfcheck", setup_local=True)
    assert raised.value.returncode == vault_selfcheck.EXIT_REFUSED


@pytest.fixture
def kms_vault(local_vault, settings, tmp_path, monkeypatch):
    """A kms-configured vault whose provider is the local one: moto can't unwrap a content key (SP1),
    and what is checked here is when the keys check runs, not KMS itself."""
    from identity_vault.keys.local import LocalKeyProvider
    from tests.support import ROLES

    settings.VAULT = dataclasses.replace(settings.VAULT, key_provider="kms", local_key_dir=None, kms_roles=ROLES)
    monkeypatch.setattr(vault_selfcheck, "get_provider", lambda vault: LocalKeyProvider(tmp_path / "keys"))
    return settings.VAULT


def test_with_kms_the_keys_check_runs_only_when_asked(kms_vault, captured_logs, tmp_path):
    call_command("vault_selfcheck", setup_local=True)
    assert "keys" not in check_results(captured_logs)
    assert not (tmp_path / "keys").exists()
    call_command("vault_selfcheck", keys=True)
    assert check_results(captured_logs)["keys"] == "selfcheck.ok"


def test_a_key_service_refusal_is_logged_with_its_code(kms_vault, captured_logs, monkeypatch):
    from identity_vault.keys import KeyServiceError

    class Refusing:
        def create_vault_keys(self, vault_id):
            raise KeyServiceError("AccessDeniedException")

    monkeypatch.setattr(vault_selfcheck, "get_provider", lambda vault: Refusing())
    with pytest.raises(CommandError):
        call_command("vault_selfcheck", setup_local=True, keys=True)
    (failed,) = [r for r in captured_logs.records if r.get("check") == "keys"]
    assert (failed["event"], failed["error_code"]) == ("selfcheck.failed", "AccessDeniedException")

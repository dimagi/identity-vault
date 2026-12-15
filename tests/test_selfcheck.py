"""`vault_selfcheck` against moto in-process and the compose database."""

import dataclasses

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.management.commands import vault_selfcheck

pytestmark = pytest.mark.django_db

ALL_CHECKS = ["database", "database_logging", "inbox_queue", "outbox_queue", "log_bucket", "local_keys"]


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


def test_a_missing_bucket_fails_the_check(local_vault, captured_logs):
    for queue in (local_vault.inbox_queue, local_vault.outbox_queue):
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


def test_setup_is_refused_outside_local(local_vault, settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging")
    with pytest.raises(CommandError) as raised:
        call_command("vault_selfcheck", setup_local=True)
    assert raised.value.returncode == vault_selfcheck.EXIT_REFUSED

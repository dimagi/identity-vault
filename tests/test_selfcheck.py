"""`vault_selfcheck` against moto in-process and the test database."""

import dataclasses

import boto3
import pytest
from django.core.management import call_command
from moto import mock_aws

pytestmark = pytest.mark.django_db


@pytest.fixture
def local_vault(settings, tmp_path):
    settings.VAULT = dataclasses.replace(settings.VAULT, local_key_dir=tmp_path / "keys")
    with mock_aws():
        yield settings.VAULT


def test_setup_then_every_check_passes(local_vault, captured_logs):
    call_command("vault_selfcheck", setup_local=True)
    results = {r["check"]: r["event"] for r in captured_logs.records if "check" in r}
    assert results == {
        "database": "selfcheck.ok",
        "inbox_queue": "selfcheck.ok",
        "outbox_queue": "selfcheck.ok",
        "log_bucket": "selfcheck.ok",
        "local_keys": "selfcheck.ok",
    }
    captured_logs.assert_clean()


def test_a_missing_bucket_fails_the_check(local_vault, captured_logs):
    boto3.client("sqs").create_queue(QueueName=local_vault.inbox_queue)
    boto3.client("sqs").create_queue(QueueName=local_vault.outbox_queue)
    with pytest.raises(SystemExit) as raised:
        call_command("vault_selfcheck")
    assert raised.value.code == 1
    failed = [r for r in captured_logs.records if r["event"] == "selfcheck.failed"]
    assert [r["check"] for r in failed] == ["log_bucket"]
    assert failed[0]["exc_class"].startswith("botocore.")
    captured_logs.assert_clean()


def test_setup_is_refused_outside_local(local_vault, settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging")
    with pytest.raises(SystemExit) as raised:
        call_command("vault_selfcheck", setup_local=True)
    assert raised.value.code == 2

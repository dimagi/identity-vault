"""The configuration fails closed, and names settings, never values."""

import pytest

from identity_vault.config import DEFAULT_LOCAL_KEY_DIR, ConfigError, Limits, load
from tests.support import KMS_ROLE_SETTINGS, SSO

DEPLOYED = {
    "VAULT_DB_HOST": "db.internal",
    "VAULT_DB_PORT": "5432",
    "VAULT_DB_NAME": "vault",
    "VAULT_DB_USER": "worker",
    "VAULT_DB_PASSWORD": "from-secrets-manager",
    "VAULT_DB_SSLROOTCERT": "/etc/ssl/rds-global-bundle.pem",
    "VAULT_INBOX_QUEUE": "inbox",
    "VAULT_INBOX_DLQ_QUEUE": "inbox-dlq",
    "VAULT_OUTBOX_QUEUE": "outbox",
    "VAULT_LOG_BUCKET": "log",
    **KMS_ROLE_SETTINGS,
}


def refusal(env: dict) -> tuple[str, str]:
    with pytest.raises(ConfigError) as raised:
        load(env)
    return raised.value.setting, raised.value.problem


def test_the_environment_has_no_default():
    assert refusal({}) == ("VAULT_ENVIRONMENT", "required")


def test_local_needs_only_the_environment():
    config = load({"VAULT_ENVIRONMENT": "local"})
    assert config.is_local
    assert config.key_provider == "local"
    assert config.database.port == 54329
    assert config.database.sslrootcert is None
    assert config.local_key_dir == DEFAULT_LOCAL_KEY_DIR
    assert DEFAULT_LOCAL_KEY_DIR.is_absolute()


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_deployed_defaults_to_kms_and_needs_its_settings(environment):
    config = load({"VAULT_ENVIRONMENT": environment, **DEPLOYED})
    assert config.key_provider == "kms"
    assert config.local_key_dir is None
    assert str(config.database.sslrootcert) == DEPLOYED["VAULT_DB_SSLROOTCERT"]
    setting, problem = refusal({"VAULT_ENVIRONMENT": environment})
    assert setting.startswith("VAULT_DB_")
    assert problem == "required"


def test_deployed_requires_the_database_ca_bundle():
    env = {"VAULT_ENVIRONMENT": "production", **DEPLOYED}
    del env["VAULT_DB_SSLROOTCERT"]
    assert refusal(env) == ("VAULT_DB_SSLROOTCERT", "required")


@pytest.mark.parametrize(
    ("override", "setting"),
    [
        ({"VAULT_KEY_PROVIDER": "local"}, "VAULT_KEY_PROVIDER"),
        ({"AWS_ENDPOINT_URL": "http://elsewhere:5000"}, "AWS_ENDPOINT_URL"),
        ({"AWS_ENDPOINT_URL_SQS": "http://elsewhere:5000"}, "AWS_ENDPOINT_URL_SQS"),
        ({"AWS_ENDPOINT_URL_KMS": "http://elsewhere:5000"}, "AWS_ENDPOINT_URL_KMS"),
    ],
)
def test_local_only_settings_are_refused_in_production(override, setting):
    assert refusal({"VAULT_ENVIRONMENT": "production", **DEPLOYED, **override}) == (setting, "refused")


@pytest.mark.parametrize(
    ("env", "setting"),
    [
        ({"VAULT_ENVIRONMENT": "prod-ish"}, "VAULT_ENVIRONMENT"),
        ({"VAULT_ENVIRONMENT": "local", "VAULT_KEY_PROVIDER": "hsm"}, "VAULT_KEY_PROVIDER"),
        ({"VAULT_ENVIRONMENT": "local", "VAULT_DB_PORT": "not-a-port"}, "VAULT_DB_PORT"),
    ],
)
def test_unknown_values_are_invalid_and_never_echoed(env, setting):
    with pytest.raises(ConfigError) as raised:
        load(env)
    assert raised.value.setting == setting
    assert str(raised.value) == f"{setting} invalid"


def test_the_database_password_is_not_in_the_repr():
    config = load({"VAULT_ENVIRONMENT": "production", **DEPLOYED})
    assert DEPLOYED["VAULT_DB_PASSWORD"] not in repr(config)


def test_deployed_reads_the_key_policy_roles():
    roles = load({"VAULT_ENVIRONMENT": "staging", **DEPLOYED}).kms_roles
    assert (roles.partition, roles.account_id) == ("aws", "111122223333")
    assert roles.worker == DEPLOYED["VAULT_KMS_WORKER_ROLE_ARN"]
    assert roles.admin == DEPLOYED["VAULT_KMS_ADMIN_ROLE_ARN"]
    exact = {"VAULT_KMS_ADMIN_ROLE_ARN": f"{SSO}/AWSReservedSSO_VaultAdmin_0123456789abcdef"}
    assert load({"VAULT_ENVIRONMENT": "staging", **DEPLOYED, **exact}).kms_roles.admin.endswith("0123456789abcdef")
    assert roles.root_user == "arn:aws:iam::111122223333:root"
    assert load({"VAULT_ENVIRONMENT": "local"}).kms_roles is None


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("VAULT_KMS_WORKER_ROLE_ARN", ""),
        ("VAULT_KMS_WORKER_ROLE_ARN", "arn:aws:iam::111122223333:role/identity-vault-*"),
        ("VAULT_KMS_WORKER_ROLE_ARN", "arn:aws:iam::111122223333:user/someone"),
        ("VAULT_KMS_OPERATOR_ROLE_ARN", "arn:aws:iam::444455556666:role/identity-vault-operator"),
        ("VAULT_KMS_ADMIN_ROLE_ARN", "arn:aws:iam::111122223333:role/x\n"),
        ("VAULT_KMS_ADMIN_ROLE_ARN", "arn:aws-cn:iam::111122223333:role/admin"),
        # Shapes that would fix a wider admin grant into every key:
        ("VAULT_KMS_ADMIN_ROLE_ARN", "arn:aws:iam::111122223333:role/*"),
        ("VAULT_KMS_ADMIN_ROLE_ARN", "arn:aws:iam::111122223333:role/AWSReservedSSO_VaultAdmin_" + "?" * 16),
        ("VAULT_KMS_ADMIN_ROLE_ARN", f"{SSO}/AWSReservedSSO_VaultAdmin_*"),
        ("VAULT_KMS_ADMIN_ROLE_ARN", f"{SSO}/AWSReservedSSO_VaultAdmin_Extra_0123456789abcdef"),
    ],
)
def test_key_policy_roles_must_be_exact_roles_in_one_account(setting, value):
    problem = "required" if not value else "invalid"
    assert refusal({"VAULT_ENVIRONMENT": "production", **DEPLOYED, setting: value}) == (setting, problem)


def test_the_worker_limits_have_defaults_everywhere():
    """OPS6 values, with defaults until they are set (D51)."""
    expected = Limits(new_vaults_per_day=50, verify_limit=20, verify_window_hours=24)
    assert load({"VAULT_ENVIRONMENT": "local"}).limits == expected
    assert load({"VAULT_ENVIRONMENT": "production", **DEPLOYED}).limits == expected


def test_the_worker_limits_can_be_set():
    env = {
        "VAULT_NEW_VAULTS_PER_DAY": "0",
        "VAULT_VERIFY_LIMIT": "5",
        "VAULT_VERIFY_WINDOW_HOURS": "720",
        "VAULT_DELETES_PER_SUBMITTER_HOUR": "2",
        "VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY": "1",
    }
    limits = load({"VAULT_ENVIRONMENT": "production", **DEPLOYED, **env}).limits
    assert limits == Limits(
        new_vaults_per_day=0,
        verify_limit=5,
        verify_window_hours=720,
        deletes_per_submitter_hour=2,
        non_enroller_deletes_per_submitter_day=1,
    )


def test_the_delete_rate_limit_defaults_are_d53s():
    limits = load({"VAULT_ENVIRONMENT": "local"}).limits
    assert (limits.deletes_per_submitter_hour, limits.non_enroller_deletes_per_submitter_day) == (10, 3)


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("VAULT_NEW_VAULTS_PER_DAY", "1001"),
        ("VAULT_NEW_VAULTS_PER_DAY", "-1"),
        ("VAULT_VERIFY_LIMIT", "0"),
        ("VAULT_VERIFY_LIMIT", "20.5"),
        ("VAULT_VERIFY_WINDOW_HOURS", "721"),
        ("VAULT_VERIFY_WINDOW_HOURS", " 24"),
        ("VAULT_DELETES_PER_SUBMITTER_HOUR", "0"),
        ("VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY", "0"),
    ],
)
def test_worker_limits_out_of_range_are_invalid(setting, value):
    assert refusal({"VAULT_ENVIRONMENT": "production", **DEPLOYED, setting: value}) == (setting, "invalid")


def test_deployed_requires_the_inbox_dead_letter_queue():
    env = {"VAULT_ENVIRONMENT": "production", **DEPLOYED}
    del env["VAULT_INBOX_DLQ_QUEUE"]
    assert refusal(env) == ("VAULT_INBOX_DLQ_QUEUE", "required")

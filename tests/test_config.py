"""The configuration fails closed, and names settings, never values."""

import pytest

from identity_vault.config import DEFAULT_LOCAL_KEY_DIR, ConfigError, load

DEPLOYED = {
    "VAULT_DB_HOST": "db.internal",
    "VAULT_DB_PORT": "5432",
    "VAULT_DB_NAME": "vault",
    "VAULT_DB_USER": "worker",
    "VAULT_DB_PASSWORD": "from-secrets-manager",
    "VAULT_DB_SSLROOTCERT": "/etc/ssl/rds-global-bundle.pem",
    "VAULT_INBOX_QUEUE": "inbox",
    "VAULT_OUTBOX_QUEUE": "outbox",
    "VAULT_LOG_BUCKET": "log",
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

"""The vault refuses local-only settings outside local, and names settings, never values."""

import pytest

from identity_vault.config import ConfigError, load

DEPLOYED = {
    "VAULT_DB_HOST": "db.internal",
    "VAULT_DB_PORT": "5432",
    "VAULT_DB_NAME": "vault",
    "VAULT_DB_USER": "worker",
    "VAULT_DB_PASSWORD": "from-secrets-manager",
    "VAULT_INBOX_QUEUE": "inbox",
    "VAULT_OUTBOX_QUEUE": "outbox",
    "VAULT_LOG_BUCKET": "log",
}


def test_local_needs_nothing_set():
    config = load({})
    assert config.environment == "local"
    assert config.key_provider == "local"
    assert config.database.port == 54329


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_deployed_defaults_to_kms_and_needs_its_settings(environment):
    config = load({"VAULT_ENVIRONMENT": environment, **DEPLOYED})
    assert config.key_provider == "kms"
    assert config.local_key_dir is None
    with pytest.raises(ConfigError) as raised:
        load({"VAULT_ENVIRONMENT": environment})
    assert raised.value.setting.startswith("VAULT_DB_")
    assert raised.value.problem == "required"


@pytest.mark.parametrize(
    ("override", "setting"),
    [
        ({"VAULT_KEY_PROVIDER": "local"}, "VAULT_KEY_PROVIDER"),
        ({"AWS_ENDPOINT_URL": "http://elsewhere:5000"}, "AWS_ENDPOINT_URL"),
    ],
)
def test_local_only_settings_are_refused_in_production(override, setting):
    with pytest.raises(ConfigError) as raised:
        load({"VAULT_ENVIRONMENT": "production", **DEPLOYED, **override})
    assert (raised.value.setting, raised.value.problem) == (setting, "refused")


def test_unknown_values_are_invalid_and_never_echoed():
    for env, setting in [
        ({"VAULT_ENVIRONMENT": "prod-ish"}, "VAULT_ENVIRONMENT"),
        ({"VAULT_KEY_PROVIDER": "hsm"}, "VAULT_KEY_PROVIDER"),
        ({"VAULT_DB_PORT": "not-a-port"}, "VAULT_DB_PORT"),
    ]:
        with pytest.raises(ConfigError) as raised:
            load(env)
        assert raised.value.setting == setting
        assert str(raised.value) == f"{setting} invalid"

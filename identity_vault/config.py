"""Reads the vault's configuration from the environment, refusing unsafe combinations.

The vault has three environments. `local` is a developer's machine, with the moto server standing
in for SQS and S3 and the `local` key provider standing in for KMS. `staging` and `production` are
the two vault accounts (D44). Anything that only makes sense locally is refused elsewhere, so a
misconfigured task fails at start-up instead of running with local keys or a fake endpoint.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ENVIRONMENTS = ("local", "staging", "production")
KEY_PROVIDERS = ("local", "kms")

# Local-only defaults. The database password is the compose file's throwaway one, not a secret.
LOCAL_DEFAULTS = {
    "VAULT_DB_HOST": "localhost",
    "VAULT_DB_PORT": "54329",
    "VAULT_DB_NAME": "vault",
    "VAULT_DB_USER": "vault",
    "VAULT_DB_PASSWORD": "vault-local-only",
    "VAULT_INBOX_QUEUE": "vault-inbox",
    "VAULT_OUTBOX_QUEUE": "vault-outbox",
    "VAULT_LOG_BUCKET": "vault-log",
    "VAULT_LOCAL_KEY_DIR": ".local-keys",
}


class ConfigError(Exception):
    """A configuration the vault refuses to start with: a setting's name and a fixed problem.

    Never a value. `manage.py` logs both through the allow-list (`setting`, `problem`).
    """

    PROBLEMS = ("required", "invalid", "refused")

    def __init__(self, setting: str, problem: str):
        if problem not in self.PROBLEMS:
            raise ValueError("unknown configuration problem")
        self.setting = setting
        self.problem = problem
        super().__init__(f"{setting} {problem}")


@dataclass(frozen=True)
class Database:
    host: str
    port: int
    name: str
    user: str
    password: str


@dataclass(frozen=True)
class VaultConfig:
    environment: str
    database: Database
    key_provider: str
    local_key_dir: Path | None
    inbox_queue: str
    outbox_queue: str
    log_bucket: str
    aws_endpoint_url: str | None

    @property
    def local(self) -> bool:
        return self.environment == "local"


def load(env: Mapping[str, str]) -> VaultConfig:
    environment = env.get("VAULT_ENVIRONMENT", "local")
    if environment not in ENVIRONMENTS:
        raise ConfigError("VAULT_ENVIRONMENT", "invalid")
    local = environment == "local"

    def get(name: str) -> str:
        value = env.get(name) or (LOCAL_DEFAULTS.get(name) if local else None)
        if not value:
            raise ConfigError(name, "required")
        return value

    key_provider = env.get("VAULT_KEY_PROVIDER", "local" if local else "kms")
    if key_provider not in KEY_PROVIDERS:
        raise ConfigError("VAULT_KEY_PROVIDER", "invalid")
    if key_provider == "local" and not local:
        raise ConfigError("VAULT_KEY_PROVIDER", "refused")  # local keys outside local

    # boto3 reads AWS_ENDPOINT_URL itself. Pointing a deployed vault at another endpoint would
    # send its queue and bucket traffic somewhere else, so only local may set it (the moto server).
    endpoint = env.get("AWS_ENDPOINT_URL") or None
    if endpoint and not local:
        raise ConfigError("AWS_ENDPOINT_URL", "refused")

    try:
        port = int(get("VAULT_DB_PORT"))
    except ValueError:
        raise ConfigError("VAULT_DB_PORT", "invalid") from None

    return VaultConfig(
        environment=environment,
        database=Database(
            host=get("VAULT_DB_HOST"),
            port=port,
            name=get("VAULT_DB_NAME"),
            user=get("VAULT_DB_USER"),
            password=get("VAULT_DB_PASSWORD"),
        ),
        key_provider=key_provider,
        local_key_dir=Path(get("VAULT_LOCAL_KEY_DIR")) if key_provider == "local" else None,
        inbox_queue=get("VAULT_INBOX_QUEUE"),
        outbox_queue=get("VAULT_OUTBOX_QUEUE"),
        log_bucket=get("VAULT_LOG_BUCKET"),
        aws_endpoint_url=endpoint,
    )

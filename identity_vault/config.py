"""Reads the vault's configuration from the environment, refusing unsafe combinations.

The vault has three environments. `local` is a developer's machine, with the moto server standing
in for SQS and S3 and the `local` key provider standing in for KMS. `staging` and `production` are
the two vault accounts (D44). The configuration fails closed:

- `VAULT_ENVIRONMENT` has no default, so a task definition that leaves it out doesn't start;
- anything that only makes sense locally is refused elsewhere: the `local` key provider, and every
  way of pointing AWS clients at another endpoint (`AWS_ENDPOINT_URL` and its per-service forms;
  `aws.client` also ignores endpoints from AWS config files outside local);
- outside local, the database connection requires TLS with a verified certificate.

With the `kms` key provider, the roles its key policies name (08 §5.2) come from the core stack as
configuration: the worker's and the operator's role ARNs, exact, and the `VaultAdmin` permission
set's role. All three must be roles in one account. Identity Center puts that role under the path
`aws-reserved/sso.amazonaws.com/`, sometimes followed by a region, and names it
`AWSReservedSSO_VaultAdmin_` plus 16 hex characters. The setting must have exactly that shape, with
the suffix either given or written as 16 `?`. For example:
`arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_VaultAdmin_????????????????`.
No other wildcard is accepted: the value becomes an `ArnLike` condition on every key's admin
statement, which can never be changed afterwards (`keys/policies.py`). So `role/*`, or a path-less
pattern that some other role could match, would be fixed into every key.

The action worker's limits are OPS6 values with defaults until they are set, in every environment:
- new vaults per rolling 24 hours (`VAULT_NEW_VAULTS_PER_DAY`; 04 V1c, D51);
- scored verifies per vault key (`VAULT_VERIFY_LIMIT`) per window (`VAULT_VERIFY_WINDOW_HOURS`; D51);
- the delete rate limit, per submitter (04 V1d; D36, D53): device deletes per rolling hour
  (`VAULT_DELETES_PER_SUBMITTER_HOUR`), and deletes of entries the submitter didn't enrol per
  rolling 24 hours (`VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY`). A delete over either is held
  for an operator.

A refusal is raised as a `ConfigError` naming the setting and a fixed problem, never a value.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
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
    "VAULT_INBOX_DLQ_QUEUE": "vault-inbox-dlq",
    "VAULT_OUTBOX_QUEUE": "vault-outbox",
    "VAULT_LOG_BUCKET": "vault-log",
}
DEFAULT_LOCAL_KEY_DIR = Path(__file__).resolve().parent.parent / ".local-keys"

_ROLE_ARN = r"arn:(?P<partition>aws(?:-[a-z]+)*):iam::(?P<account>[0-9]{12}):role/{name}"
ROLE_ARN = re.compile(_ROLE_ARN.replace("{name}", r"[A-Za-z0-9+=,.@_/-]{1,512}"))
VAULT_ADMIN_ROLE = re.compile(
    _ROLE_ARN.replace(
        "{name}",
        r"aws-reserved/sso\.amazonaws\.com/(?:[a-z0-9-]{1,32}/)?AWSReservedSSO_VaultAdmin_(?:[0-9a-f]{16}|\?{16})",
    )
)


class ConfigError(Exception):
    """A configuration the vault refuses to start with: a setting's name and a fixed problem.

    Never a value. `entrypoint.main` logs both through the allow-list (`setting`, `problem`).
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
    password: str = field(repr=False)
    # Outside local: `verify-full` against this CA bundle (the RDS one, carried in the image, I1b).
    sslrootcert: Path | None = None


@dataclass(frozen=True)
class KmsRoles:
    """The principals a vault key's policy names (08 §5.2), all in the vault's own account."""

    partition: str
    account_id: str
    worker: str
    operator: str
    # Identity Center's VaultAdmin role, for `ArnLike`: its exact ARN, or the suffix as 16 `?`.
    admin: str

    @property
    def root_user(self) -> str:
        return f"arn:{self.partition}:iam::{self.account_id}:root"


# The action worker's limits: (default, lowest, highest). The defaults are D51's and D53's; the
# bounds only refuse a value that can't be meant. A non-enroller's single delete must never be held,
# so that limit is at least 1.
LIMITS = {
    "VAULT_NEW_VAULTS_PER_DAY": (50, 0, 1000),
    "VAULT_VERIFY_LIMIT": (20, 1, 10_000),
    "VAULT_VERIFY_WINDOW_HOURS": (24, 1, 720),
    "VAULT_DELETES_PER_SUBMITTER_HOUR": (10, 1, 10_000),
    "VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY": (3, 1, 10_000),
}


@dataclass(frozen=True)
class Limits:
    """How many new vaults the vault creates per rolling 24 hours, how many verifies of one vault key
    it scores per window (04 V1c, D51), and how many device deletes one submitter may make before the
    next is held (04 V1d, D53)."""

    new_vaults_per_day: int
    verify_limit: int
    verify_window_hours: int
    deletes_per_submitter_hour: int = LIMITS["VAULT_DELETES_PER_SUBMITTER_HOUR"][0]
    non_enroller_deletes_per_submitter_day: int = LIMITS["VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY"][0]


@dataclass(frozen=True)
class VaultConfig:
    environment: str
    database: Database
    key_provider: str
    local_key_dir: Path | None
    kms_roles: KmsRoles | None
    inbox_queue: str
    inbox_dlq_queue: str
    outbox_queue: str
    log_bucket: str
    aws_endpoint_url: str | None
    limits: Limits

    @property
    def is_local(self) -> bool:
        return self.environment == "local"


def load(env: Mapping[str, str]) -> VaultConfig:
    environment = env.get("VAULT_ENVIRONMENT")
    if not environment:
        raise ConfigError("VAULT_ENVIRONMENT", "required")
    if environment not in ENVIRONMENTS:
        raise ConfigError("VAULT_ENVIRONMENT", "invalid")
    is_local = environment == "local"

    def require(name: str) -> str:
        value = env.get(name) or (LOCAL_DEFAULTS.get(name) if is_local else None)
        if not value:
            raise ConfigError(name, "required")
        return value

    key_provider = env.get("VAULT_KEY_PROVIDER", "local" if is_local else "kms")
    if key_provider not in KEY_PROVIDERS:
        raise ConfigError("VAULT_KEY_PROVIDER", "invalid")
    if key_provider == "local" and not is_local:
        raise ConfigError("VAULT_KEY_PROVIDER", "refused")

    # boto3 also reads AWS_ENDPOINT_URL_<SERVICE>. Pointing a deployed vault at another endpoint
    # would send its queue, bucket and key traffic somewhere else, so only local may set any of them.
    endpoint_names = sorted(name for name in env if name.startswith("AWS_ENDPOINT_URL") and env[name])
    if endpoint_names and not is_local:
        raise ConfigError(endpoint_names[0], "refused")

    try:
        port = int(require("VAULT_DB_PORT"))
    except ValueError:
        raise ConfigError("VAULT_DB_PORT", "invalid") from None

    sslrootcert = None
    if not is_local:
        sslrootcert = Path(require("VAULT_DB_SSLROOTCERT"))

    kms_roles = _kms_roles(require) if key_provider == "kms" else None

    return VaultConfig(
        environment=environment,
        database=Database(
            host=require("VAULT_DB_HOST"),
            port=port,
            name=require("VAULT_DB_NAME"),
            user=require("VAULT_DB_USER"),
            password=require("VAULT_DB_PASSWORD"),
            sslrootcert=sslrootcert,
        ),
        key_provider=key_provider,
        local_key_dir=Path(env.get("VAULT_LOCAL_KEY_DIR") or DEFAULT_LOCAL_KEY_DIR)
        if key_provider == "local"
        else None,
        kms_roles=kms_roles,
        inbox_queue=require("VAULT_INBOX_QUEUE"),
        inbox_dlq_queue=require("VAULT_INBOX_DLQ_QUEUE"),
        outbox_queue=require("VAULT_OUTBOX_QUEUE"),
        log_bucket=require("VAULT_LOG_BUCKET"),
        aws_endpoint_url=env.get("AWS_ENDPOINT_URL") or None,
        limits=_limits(env),
    )


def _limits(env: Mapping[str, str]) -> Limits:
    values = {}
    for name, (default, lowest, highest) in LIMITS.items():
        text = env.get(name)
        if not text:
            values[name] = default
            continue
        if not re.fullmatch(r"[0-9]{1,6}", text) or not lowest <= int(text) <= highest:
            raise ConfigError(name, "invalid")
        values[name] = int(text)
    return Limits(
        new_vaults_per_day=values["VAULT_NEW_VAULTS_PER_DAY"],
        verify_limit=values["VAULT_VERIFY_LIMIT"],
        verify_window_hours=values["VAULT_VERIFY_WINDOW_HOURS"],
        deletes_per_submitter_hour=values["VAULT_DELETES_PER_SUBMITTER_HOUR"],
        non_enroller_deletes_per_submitter_day=values["VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY"],
    )


def _kms_roles(require) -> KmsRoles:
    accounts = set()
    arns = {}
    for name, pattern in (
        ("VAULT_KMS_WORKER_ROLE_ARN", ROLE_ARN),
        ("VAULT_KMS_OPERATOR_ROLE_ARN", ROLE_ARN),
        ("VAULT_KMS_ADMIN_ROLE_ARN", VAULT_ADMIN_ROLE),
    ):
        value = require(name)
        match = pattern.fullmatch(value)
        if match is None:
            raise ConfigError(name, "invalid")
        accounts.add((match["partition"], match["account"]))
        if len(accounts) > 1:
            raise ConfigError(name, "invalid")
        arns[name] = value
    ((partition, account_id),) = accounts
    return KmsRoles(
        partition=partition,
        account_id=account_id,
        worker=arns["VAULT_KMS_WORKER_ROLE_ARN"],
        operator=arns["VAULT_KMS_OPERATOR_ROLE_ARN"],
        admin=arns["VAULT_KMS_ADMIN_ROLE_ARN"],
    )

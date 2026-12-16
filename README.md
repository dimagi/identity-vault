# identity-vault

An extension project for [connect-id](https://github.com/dimagi/connect-id), the PersonalID
server.

The identity vault is the isolated service behind PersonalID Identity Services. It stores
biometric templates and does the matching: it enrols a person's template and checks later
captures against it. The vault runs in its own cloud accounts, separate from PersonalID. It has
no inbound endpoint. It pulls sealed actions from PersonalID's queue and sends results back the
same way, so raw biometric data never passes through PersonalID in readable form.

The first use is a proof of concept for asynchronous palm biometrics.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server, which relays actions
  to the vault and stores their results.
- [identity-protocols](https://github.com/dimagi/identity-protocols): the shared message formats
  and test vectors.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. Nothing here is ready for use yet.

## Development

You need [uv](https://docs.astral.sh/uv/) and Docker with Compose.

| Command | What it does |
|---|---|
| `make test` | Starts the compose Postgres, then runs the tests. AWS is mocked in-process by moto |
| `make up` | Starts Postgres and the moto server, then runs the vault image once: migrations, then `vault_selfcheck` |
| `make down` | Stops the compose services |
| `make lint` | `ruff check` and `ruff format --check` |
| `make migrations-check` | Fails if a model change has no migration |
| `make check` | `lint`, `migrations-check` and `test` |

`VAULT_ENVIRONMENT` has no default. Set `VAULT_ENVIRONMENT=local` to run `manage.py` yourself; the
make targets and compose set it.

Keys:
- `manage.py vault_create_keys <vault_id>` creates a vault's transport and at-rest keys, or confirms
  the ones it has. It logs the key ID and the public key's SHA-256. It runs `create_vault_keys`, the
  key work of PersonalID's `create_vault` command (whose reply, `publish_transport_key`, also
  publishes the key), and it is idempotent per vault.
- Locally the key provider is `local`, with keys in `.local-keys/`. In staging and production it is
  `kms`, which needs the roles its key policies name. The core stack (I1a, not yet written) will
  provide them:
  - `VAULT_KMS_WORKER_ROLE_ARN` and `VAULT_KMS_OPERATOR_ROLE_ARN`, exact role ARNs;
  - `VAULT_KMS_ADMIN_ROLE_ARN`, Identity Center's `VaultAdmin` role, which lives under
    `aws-reserved/sso.amazonaws.com/`. It must have exactly that shape, with its 16-character
    suffix given or written as `?`s, for example
    `arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_VaultAdmin_????????????????`.
    `config.py` refuses anything wider.
- `manage.py vault_selfcheck --keys` round-trips the self-check vault's keys with the kms provider
  too. Its first run creates two KMS keys, so it is for vault-staging and new accounts.

Layout:
- `identity_vault/entrypoint.py` is how every process starts (`manage.py`).
- `identity_vault/config.py` reads the environment and fails closed. It refuses local-only settings in
  staging and production: the `local` key provider, and any `AWS_ENDPOINT_URL` variable. Outside local,
  the database connection requires verified TLS.
- `identity_vault/aws.py` builds every AWS client. Outside local, clients ignore configured endpoints.
- `identity_vault/logs.py` is the allow-list for every line the process writes, including stdout,
  stderr, warnings and uncaught exceptions.
- `identity_vault/ids.py` defines every ID format once, for the logs, the keys and the database.
- `identity_vault/keys/` holds the key providers (`local.py`, `kms.py`), the key policies the kms
  provider writes (`policies.py`), and how an entry's templates are sealed (`entries.py`).
- `identity_vault/core/` holds the models, migrations and management commands, and creating a
  vault's keys once per vault (`vault_keys.py`).
- `identity_vault/outbox.py` builds and sends the vault's outbox messages.
- `infra/` holds the CloudFormation templates, and in `infra/policies/` the documents the core stack
  will attach.

Rules for vault code:
- **Log only registered events and allow-listed fields** (`identity_vault/logs.py`). Vault code that
  logs anything else, at any level, fails its tests, and `print()` fails lint. stdout and stderr reach
  the log only as character counts, so management commands log events rather than printing. Never log
  vectors, envelopes, keys, metadata documents, scores, usernames or exception messages (08 §7).
- **Check decrypted content with `validation.failure_code`,** which returns a code. Never call a
  validator's `validate`, whose error message quotes the instance.
- **The vault log (`LogEvent`) is append-only:** Django refuses changes, and database triggers refuse
  them for any login but the table's owner. The worker's login must not own the table.
- **PostgreSQL's own logs carry no values.** Statements are sent with server-side binding, and the
  server logs no statements, no failing statements and no error details. Compose and the RDS
  parameter group set this, and `vault_selfcheck` checks it.
- **Local keys are generated** in `.local-keys/` at the repo root, or in a compose volume, and never
  committed.
- **Key policies are written from reviewed code** (`keys/policies.py`). The worker creates keys with
  KMS's lockout check bypassed and can never change a policy afterwards, so a policy change is a
  change to that module and its tests, which compare each policy with 08 §5.2's table and V1b's
  additions to it. A change reaches only keys created afterwards. VaultAdmin has to update existing
  keys' policies to match, since the worker refuses a key whose policy differs.
- **Tests that commit across connections** (races) use the `committing_db` fixture, not
  `django_db(transaction=True)`: the flush after them has to get past the vault log's TRUNCATE
  trigger.

## Commits

Commit messages are semantic, in commcare-connect's format: `type(scope): subject`, for example
`feat(keys): add the kms key provider` or `fix(logs): drop unlisted extras`. The subject is
lowercase plain words. Each commit holds one type of change, so split mixed work, and add a short
body when the reason isn't obvious. Pull requests are merged with a merge commit, by convention
rather than by a repository setting, so every commit lands on `main` and is reviewed on its own.

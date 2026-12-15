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

Layout:
- `identity_vault/entrypoint.py` is how every process starts (`manage.py`).
- `identity_vault/config.py` reads the environment and fails closed. It refuses local-only settings in
  staging and production: the `local` key provider, and any `AWS_ENDPOINT_URL` variable. Outside local,
  the database connection requires verified TLS.
- `identity_vault/aws.py` builds every AWS client. Outside local, clients ignore configured endpoints.
- `identity_vault/logs.py` is the allow-list for every line the process writes, including stdout,
  stderr, warnings and uncaught exceptions.
- `identity_vault/ids.py` defines every ID format once, for the logs, the keys and the database.
- `identity_vault/keys/` holds the key providers.
- `identity_vault/core/` holds the models, migrations and management commands.
- `infra/` holds the CloudFormation templates.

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

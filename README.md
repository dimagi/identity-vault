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
| `make lint` | `ruff check` and `ruff format --check` |
| `make migrations-check` | Fails if a model change has no migration |
| `make check` | All of the above but `up` |

Layout:
- `identity_vault/config.py` reads the environment. It refuses local-only settings (the `local` key
  provider, an `AWS_ENDPOINT_URL`) in staging and production.
- `identity_vault/logs.py` is the allow-list every log line goes through, including stderr,
  warnings and uncaught exceptions.
- `identity_vault/keys/` holds the key providers.
- `identity_vault/core/` holds the models and management commands.
- `infra/` holds the CloudFormation templates.

Rules that the tests and lint enforce:
- **Log only through the allow-list.** Use event names and allow-listed fields
  (`identity_vault/logs.py`). Vault code that logs anything else fails its tests, and `print()`
  fails lint. Never log vectors, envelopes, keys, metadata, scores or exception messages.
- **Validation on decrypted content returns a code** (`identity_vault/validation.py`), never the
  validator's message, which quotes the instance.
- **The vault log (`LogEvent`) is append-only,** in Django and in the database.
- **Local keys are generated** in `.local-keys/`, or a compose volume, and never committed.

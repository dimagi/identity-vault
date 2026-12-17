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
| `make worker` | After `make up`, runs the action worker against them until stopped |
| `make down` | Stops the compose services |
| `make lint` | `ruff check` and `ruff format --check` |
| `make migrations-check` | Fails if a model change has no migration |
| `make check` | `lint`, `migrations-check` and `test` |

`VAULT_ENVIRONMENT` has no default. Set `VAULT_ENVIRONMENT=local` to run `manage.py` yourself; the
make targets and compose set it.

The action worker (`manage.py vault_worker`, `identity_vault/worker/`):
- **Takes PersonalID's inbox into the database.** Each message is parsed strictly, checked as
  PersonalID checked it, and stored by its own ID before its SQS message is deleted. A redelivery
  changes nothing, and a worker killed at any point loses nothing.
- **Processes each command, then each action, once.** It re-checks every envelope as the vault, opens
  it with the vault's own key, and enrols, verifies or deletes under a lock on the vault key. A verify
  parks, for up to 30 days, until its enrolment arrives and its model is registered.
- **Deletes softly (D36, D47, D53).** A device delete naming the entry's case, or an admin
  `delete_entry`, withdraws the entry: it leaves matching at once, keeps its key material for 72 hours
  so the delete can be undone, and is then purged by the loop. A key with no entry is pre-tombstoned,
  so a later enrolment is discarded. A device delete naming another case is `CASE_MISMATCH`, and isn't
  recorded. Every delete that takes effect is recorded (`Deletion`) and in the vault log, a second
  one too: an entry stays withdrawn while any of its deletes stands.
- **Answers on the outbox only after the commit.** Results are written in the same transaction as
  the change they report, and each pass of the loop sends them once its work has committed, until the
  outbox takes them.
- **Fails safe.** A failed action or command is retried for up to 24 hours, or answered `error` at
  once when no retry can help (a disabled key, say), so nothing waits for ever. A failed pass is
  logged, and the loop pauses and goes on.
- **Limits (D51, D53):**
  - `create_vault` is capped at 50 new vaults per rolling 24 hours;
  - each vault key at 20 scored verifies per 24 hours;
  - each vault at one key rotation per 24 hours;
  - **the delete rate limit**, per submitter in each vault: a submitter's 11th device delete in a
    rolling hour is held, and their 4th in 24 hours of entries they didn't enrol. A held delete has
    taken effect, its entry out of matching, but it isn't purged or answered until an operator
    releases it; `delete.held` alerts at once, naming its action ID, and `delete.held_overdue` after
    7 days. Admin deletes are never held or counted.

  Set `VAULT_NEW_VAULTS_PER_DAY`, `VAULT_VERIFY_LIMIT`, `VAULT_VERIFY_WINDOW_HOURS`,
  `VAULT_DELETES_PER_SUBMITTER_HOUR` and `VAULT_NON_ENROLLER_DELETES_PER_SUBMITTER_DAY` to change
  them. The inbox's dead-letter queue is `VAULT_INBOX_DLQ_QUEUE`.
- **Operator commands,** each run as the operator role with the operator's database login. Each only
  records a decision, naming the operator by their IAM session name; the worker carries it out on its
  next pass, since only it writes entries and the outbox. A release or an undo names one delete by
  its own ID and gives a reason from a closed list, and its outcome is the worker's
  `decision.carried_out` log line. A decision that fails is logged (`decision.failed`) and tried
  again next pass; the rest of the pass goes on.
  - `manage.py vault_request_drain` drains the inbox's dead-letter queue through the normal intake.
    Nobody redrives it by hand;
  - `manage.py vault_release_held <action_id> --reason {reviewed,other}` releases a held delete: it is
    answered `ok`, and purged 72 hours after it took effect, or at once if that has passed;
  - `manage.py vault_undo_delete <action_id or command_id> --reason
    {mistaken_delete,malicious_delete,other}` undoes one delete, within 72 hours of it, or, if held,
    at any age before its release. A held delete is answered `ok` first. Once none of the entry's
    deletes is left standing, it matches again (a pre-tombstone is removed instead), and
    `entry_reinstated` tells PersonalID.
- **Copies the vault log to its bucket** each pass, after sending results, one object per event at
  `v1/<YYYY>/<MM>/<DD>/<event_id>.json`: compact JSON with `ver`, `seq` (the row's primary key),
  `vault_id` and the event's columns (`identity_vault/vault_log.py`). Copying again writes the same
  bytes. For now the bucket has object lock enabled but no default retention, and results don't wait
  for their events' copies (D53; the design record's hardening items 19 and 20).
- **Its database login is checked:** `manage.py vault_selfcheck --worker`, run as the worker's
  login, fails if it can write operator decisions, change the vault log beyond `shipped_at`, or own
  or act as the tables' owner (`identity_vault/core/grants.py`).
- **Until V2,** `register_model` is answered `error` (D51). So no verify is scored: each parks waiting
  for its model and resolves `MODEL_NOT_REGISTERED` after 30 days. The matcher is a stub that scores
  by cosine similarity, for the tests and V2's start; V2 brings the real one.
- **Tests run identity-protocols' scenario vectors** for the vault's party, through the real worker,
  pinned to the same commit as the library.

Keys:
- `manage.py vault_create_keys <vault_id>` creates a vault's transport and at-rest keys, or confirms
  the ones it has. It logs the key ID and the public key's SHA-256. It runs `create_vault_keys`, the
  key work of PersonalID's `create_vault` command, and it is idempotent per vault.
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
- `identity_vault/core/` holds the models, migrations and management commands, creating and
  rotating a vault's keys (`vault_keys.py`), the database logins' grants (`grants.py`), and how an
  operator command names the operator and records a decision (`operators.py`).
- `identity_vault/worker/` is the action worker: intake, actions, commands, deletes and the purge,
  operator decisions, the drain, copying the log (`shipping.py`), sending and the loop.
- `identity_vault/vault_log.py` is the vault log's object format and bucket.
- `identity_vault/matching/` is the matcher registry by modality, with the stub palm matcher.
- `identity_vault/outbox.py` builds the vault's outbox messages, each checked as PersonalID checks it,
  and sends them.
- `infra/` holds the CloudFormation templates, and in `infra/policies/` the documents the core stack
  will attach.

Rules for vault code:
- **Log only registered events and allow-listed fields** (`identity_vault/logs.py`). Vault code that
  logs anything else, at any level, fails its tests, and `print()` fails lint. stdout and stderr reach
  the log only as character counts, so management commands log events rather than printing. Never log
  vectors, envelopes, keys, metadata documents, scores, usernames or exception messages (08 §7).
- **Log IDs that come from a message through `logs.checked`,** which leaves out a value that fails its
  check, instead of logging it as dropped.
- **Parse every message with identity-protocols' `encoding.loads`,** never `json.loads`: it refuses
  duplicate keys and NaN, which a schema can't see, and NUL, which PostgreSQL can't store.
- **Check decrypted content with identity-protocols' checks, or `validation.failure_code`,** which
  return codes. Never call a validator's `validate`, whose error message quotes the instance.
- **Send to the outbox only through `worker.sending.queue`,** inside the transaction that makes the
  change it reports; the loop sends it. Never keep an envelope, a decrypted record or a score anywhere but where the
  worker does: an inbox row until its action is final, an entry's sealed templates, and a result.
- **The vault log (`LogEvent`) is append-only:** Django refuses changes, and database triggers refuse
  them for any login but the table's owner. The worker's login must not own the table. It names an
  action by its envelope's digest, and by its IDs only once they have passed the ID loop.
- **Operator decisions are written only by the operator's database login;** the worker only reads
  them.
- **A new table needs its worker grants** in `identity_vault/core/grants.py`, the one list of each
  login's grants; a test fails without them. The tests run the worker and the operator's commands
  under those grants.
- **Every change to a delete's state is made in `worker/deletes.py`,** under the vault key's lock:
  taking effect, holding, releasing, undoing and purging.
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

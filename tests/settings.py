"""Settings for the tests: a clean local environment, whatever the developer's shell holds.

pytest-django loads these before any conftest, so the environment is fixed here. The shell's
`VAULT_*` settings, AWS endpoints and AWS config files are dropped, so moto can run in-process.
"""

import os

for _name in list(os.environ):
    if _name.startswith(("VAULT_", "AWS_ENDPOINT_URL")) or _name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        del os.environ[_name]
os.environ.update(
    {
        "VAULT_ENVIRONMENT": "local",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "eu-west-1",
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
    }
)

from identity_vault.settings import *  # noqa: E402, F403

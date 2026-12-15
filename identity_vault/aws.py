"""AWS clients for the vault. Vault code builds every client here, never with a bare `boto3.client`.

Outside local, clients ignore every configured endpoint: `AWS_ENDPOINT_URL` and its per-service
forms, and `endpoint_url` in AWS config files. They reach only AWS's own endpoints for the region.
`config.load` already refuses the environment variables outside local; this also covers the
config-file path, which isn't in the environment at all.

Locally, a client uses the moto server named by `AWS_ENDPOINT_URL`, or, with none (the tests), moto
running in-process.
"""

import boto3
from botocore.config import Config
from django.conf import settings

# Short timeouts and one retry: a slow AWS call should fail fast and leave the work for a retry.
_TIMEOUTS = {"connect_timeout": 2, "read_timeout": 5, "retries": {"max_attempts": 2}}


def client(service: str):
    vault = settings.VAULT
    return boto3.client(
        service,
        endpoint_url=vault.aws_endpoint_url if vault.is_local else None,
        config=Config(ignore_configured_endpoint_urls=not vault.is_local, **_TIMEOUTS),
    )

"""Outside local, AWS clients reach only AWS, whatever endpoint the environment configures."""

import dataclasses

from identity_vault import aws


def test_outside_local_configured_endpoints_are_ignored(settings, monkeypatch):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging", aws_endpoint_url=None)
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://elsewhere.invalid:5000")
    monkeypatch.setenv("AWS_ENDPOINT_URL_SQS", "http://elsewhere.invalid:5000")
    assert aws.client("sqs").meta.endpoint_url == "https://sqs.eu-west-1.amazonaws.com"


def test_a_long_poll_gets_a_longer_read_timeout():
    assert aws.client("sqs").meta.config.read_timeout == 5
    assert aws.client("sqs", read_timeout=15).meta.config.read_timeout == 15


def test_locally_the_configured_moto_endpoint_is_used(settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, aws_endpoint_url="http://moto:5000")
    assert aws.client("sqs").meta.endpoint_url == "http://moto:5000"

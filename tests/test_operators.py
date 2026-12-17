"""Naming the operator behind an operator command (`core.operators`; 08 §5.1; R8)."""

import dataclasses

import pytest
from django.core.management.base import CommandError

from identity_vault.core import operators


class Sts:
    def __init__(self, arn: str):
        self.arn = arn

    def get_caller_identity(self):
        return {"Arn": self.arn}


@pytest.fixture
def caller(monkeypatch):
    def set_arn(arn: str):
        monkeypatch.setattr(operators.aws, "client", lambda service: Sts(arn))

    return set_arn


def deployed(settings):
    settings.VAULT = dataclasses.replace(settings.VAULT, environment="staging")


def test_an_assumed_role_is_named_by_its_session_name(caller, settings):
    deployed(settings)
    caller("arn:aws:sts::111122223333:assumed-role/VaultOperator/ops-person")
    assert operators.operator_name() == "ops-person"


def test_outside_local_anything_but_an_assumed_role_is_refused(caller, settings, captured_logs):
    deployed(settings)
    caller("arn:aws:iam::111122223333:user/someone")
    with pytest.raises(CommandError) as raised:
        operators.operator_name()
    assert raised.value.returncode == operators.EXIT_REFUSED
    assert [r["event"] for r in captured_logs.records] == ["decision.refused"]
    captured_logs.assert_clean("someone")


def test_locally_a_user_is_named_local(caller):
    caller("arn:aws:iam::111122223333:user/developer")
    assert operators.operator_name() == "local"

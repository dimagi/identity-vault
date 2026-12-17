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


@pytest.mark.parametrize("delete_id", ["uk-1-x", "not-an-id", "6F1C1A5E-2C1F-4C6B-9A0E-3F0B8C6D7E21"])
def test_a_decision_names_a_delete_by_its_own_id(caller, delete_id):
    caller("arn:aws:iam::111122223333:user/developer")
    with pytest.raises(CommandError):
        operators.record_decision("undo_delete", delete_id=delete_id, reason="other")

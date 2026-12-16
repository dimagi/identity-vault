"""The worker's KMS permissions, `infra/policies/worker-kms.json` (04 V1b; 08 §5.1; D50, review B1.9).

I1a's core stack attaches this document to the worker role, through `Fn::Sub`. These tests pin it to
V1b's conditions and to what the kms provider actually sends, so neither can drift alone.
"""

import json
from pathlib import Path

from identity_vault.keys import kms, policies

POLICY = json.loads((Path(__file__).resolve().parent.parent / "infra/policies/worker-kms.json").read_text())
KEY_ARNS = "arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/*"
ALIAS_ARNS = "arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:alias/identity-vault/*"


def actions(statement: dict) -> list[str]:
    return [statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"]


def statement_for(action: str, **condition) -> dict:
    matches = [s for s in POLICY["Statement"] if action in actions(s) and (not condition or s.get("Condition"))]
    if condition:
        matches = [s for s in matches if all(s["Condition"].get(k) == v for k, v in condition.items())]
    (statement,) = matches
    return statement


def test_create_key_carries_exactly_v1bs_conditions():
    create = statement_for("kms:CreateKey")
    assert create["Resource"] == "*"
    assert create["Condition"] == {
        "Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true", "kms:MultiRegion": "false"},
        "StringEquals": {
            "kms:KeyOrigin": "AWS_KMS",
            "kms:KeySpec": ["RSA_3072", "SYMMETRIC_DEFAULT"],
            "kms:KeyUsage": "ENCRYPT_DECRYPT",
        },
    }


def test_the_worker_may_only_create_name_read_and_use_keys():
    # Read-only GetKeyPolicy lets the worker check a key it adopts (08 §5.2); nothing here changes one.
    assert all(s["Effect"] == "Allow" for s in POLICY["Statement"])
    granted = {action for s in POLICY["Statement"] for action in actions(s)}
    assert granted == {
        "kms:CreateKey",
        "kms:TagResource",
        "kms:CreateAlias",
        "kms:DescribeKey",
        "kms:GetPublicKey",
        "kms:GetKeyPolicy",
        "kms:Decrypt",
        "kms:GenerateDataKey",
    }


def test_only_creating_and_tagging_name_more_than_this_accounts_keys():
    for statement in POLICY["Statement"]:
        if set(actions(statement)) & {"kms:CreateKey", "kms:TagResource"}:
            assert statement["Resource"] == "*"
        elif "kms:CreateAlias" in actions(statement):
            assert statement["Resource"] == [ALIAS_ARNS, KEY_ARNS]
        else:
            assert statement["Resource"] == KEY_ARNS


def test_tagging_is_limited_to_the_kid_tag():
    tagging = statement_for("kms:TagResource")
    assert tagging["Condition"] == {"ForAllValues:StringEquals": {"aws:TagKeys": [kms.KID_TAG]}}


def test_unwrapping_is_limited_as_the_key_policies_limit_it():
    assert statement_for("kms:Decrypt", StringEquals={"kms:EncryptionAlgorithm": policies.TRANSPORT_ALGORITHM})
    data_keys = statement_for("kms:GenerateDataKey")
    assert set(actions(data_keys)) == {"kms:GenerateDataKey", "kms:Decrypt"}
    assert data_keys["Condition"] == {
        "Null": {"kms:EncryptionContext:vault_id": "false", "kms:EncryptionContext:vault_key": "false"},
        "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["vault_id", "vault_key"]},
    }


def test_the_provider_asks_only_for_what_the_policy_allows():
    create = statement_for("kms:CreateKey")["Condition"]
    assert {key["KeySpec"] for key in kms.KEY_PROPERTIES.values()} == set(create["StringEquals"]["kms:KeySpec"])
    assert ALIAS_ARNS.endswith(kms.ALIAS_PREFIX.removeprefix("alias/") + "*")

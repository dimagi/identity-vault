"""The kms key provider, against moto in-process and botocore's Stubber (V1b; 08 §5.2).

moto stands in for KMS everywhere except unwrapping a content key: it fakes asymmetric decryption
(SP1), so that call is checked here for its parameters and error mapping, and live against
vault-staging through `vault_selfcheck --keys` once I1a's roles exist.
"""

import fnmatch
import json
import os

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from moto import mock_aws

from identity_vault import aws
from identity_vault.config import load
from identity_vault.keys import (
    CorruptKey,
    DecryptFailed,
    InvalidKeyInput,
    KeyServiceError,
    UnknownKey,
    encryption_context,
    get_provider,
)
from identity_vault.keys.kms import KmsKeyProvider, alias_name, key_description
from identity_vault.keys.policies import key_policy
from tests.support import ACCOUNT, KMS_ROLE_SETTINGS, OPERATOR, ROLES, ROOT, SSO, WORKER

VAULT_ID = "vlt_" + "a" * 26
OTHER_VAULT_ID = "vlt_" + "b" * 26
VAULT_KEY = "uk-1-k3f9q2abcd-0f8fad5b-d9cb-469f-a165-70867728950e"
VAULT_ADMIN_SESSION_ROLE = f"{SSO}/AWSReservedSSO_VaultAdmin_0123456789abcdef"
# Principals 08 §5.1 lists that must get nothing on a vault key.
NOBODY = [
    f"{SSO}/AWSReservedSSO_VaultOperator_0123456789abcdef",
    f"{SSO}/AWSReservedSSO_VaultStagingDeveloper_0123456789abcdef",
    f"arn:aws:iam::{ACCOUNT}:role/identity-vault-github-deploy",
    f"arn:aws:iam::{ACCOUNT}:role/identity-vault-cfn-exec",
    f"arn:aws:iam::{ACCOUNT}:role/identity-vault-task-execution",
    "arn:aws:iam::444455556666:role/identity-vault-worker",
]

# 08 §5.2's table, written out here rather than taken from `policies`, so the test checks the
# policy against the spec and not against itself. Each action maps to its extra conditions.
ADMIN = {
    action: {}
    for action in (
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:ListResourceTags",
        "kms:PutKeyPolicy",
        "kms:DisableKey",
        "kms:EnableKey",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:CreateAlias",
        "kms:UpdateAlias",
        "kms:DeleteAlias",
    )
}
OPERATOR_GRANTS = {"kms:DescribeKey": {}, "kms:ScheduleKeyDeletion": {}, "kms:CancelKeyDeletion": {}}
TRANSPORT_TABLE = {
    WORKER: {
        "kms:Decrypt": {"StringEquals": {"kms:EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}},
        "kms:DescribeKey": {},
        "kms:GetPublicKey": {},
        "kms:GetKeyPolicy": {},
        "kms:CreateAlias": {},
    },
    OPERATOR: OPERATOR_GRANTS,
    VAULT_ADMIN_SESSION_ROLE: {**ADMIN, "kms:CancelKeyDeletion": {}},
    ROOT: ADMIN,
    **{principal: {} for principal in NOBODY},
}
CONTEXT_RULE = {
    "StringEquals": {"kms:EncryptionContext:vault_id": VAULT_ID},
    "Null": {"kms:EncryptionContext:vault_key": "false"},
    "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["vault_id", "vault_key"]},
}
AT_REST_TABLE = {
    **TRANSPORT_TABLE,
    WORKER: {
        "kms:GenerateDataKey": CONTEXT_RULE,
        "kms:Decrypt": CONTEXT_RULE,
        "kms:DescribeKey": {},
        "kms:GetKeyPolicy": {},
        "kms:CreateAlias": {},
    },
}


def granted(policy: dict, principal_arn: str) -> dict[str, dict]:
    """What the policy's Allow statements grant `principal_arn`, with each grant's other conditions."""
    grants: dict[str, dict] = {}
    for statement in policy["Statement"]:
        if statement["Effect"] != "Allow":
            continue
        # Every Allow names the account and narrows it to one role (08 §5.2's model).
        assert statement["Principal"] == {"AWS": ROOT}
        conditions = dict(statement["Condition"])
        (operator, value), *rest = [(k, conditions.pop(k)) for k in ("ArnEquals", "ArnLike") if k in conditions]
        assert not rest and set(value) == {"aws:PrincipalArn"}
        pattern = value["aws:PrincipalArn"]
        matched = principal_arn == pattern if operator == "ArnEquals" else fnmatch.fnmatchcase(principal_arn, pattern)
        if matched:
            for action in statement["Action"]:
                assert action not in grants, "one grant per action and principal"
                grants[action] = conditions
    return grants


@pytest.fixture
def kms():
    with mock_aws():
        yield aws.client("kms")


@pytest.fixture
def create_calls(kms):
    """The parameters of every CreateKey the provider sends."""
    calls = []
    kms.meta.events.register("provide-client-params.kms.CreateKey", lambda params, **_: calls.append(dict(params)))
    return calls


@pytest.fixture
def provider(kms, create_calls):
    return KmsKeyProvider(ROLES, client=kms)


@pytest.fixture
def ids(provider):
    return provider.create_vault_keys(VAULT_ID)


def stubbed(kid: str, key_spec: str = "RSA_3072", **overrides):
    """A provider on a stubbed client whose first calls resolve `kid`'s alias to a conforming key."""
    client = boto3.client("kms", region_name="eu-west-1")
    stubber = Stubber(client)
    metadata = {
        "KeyId": "1234abcd-12ab-34cd-56ef-1234567890ab",
        "Arn": f"arn:aws:kms:eu-west-1:{ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "Description": key_description(kid),
        "KeySpec": key_spec,
        "KeyUsage": "ENCRYPT_DECRYPT",
        "Origin": "AWS_KMS",
        "MultiRegion": False,
        "KeyManager": "CUSTOMER",
        **overrides,
    }
    stubber.add_response("describe_key", {"KeyMetadata": metadata}, {"KeyId": alias_name(kid)})
    stubber.add_response(
        "get_key_policy",
        {"Policy": json.dumps(key_policy(kid, ROLES))},
        {"KeyId": metadata["Arn"], "PolicyName": "default"},
    )
    return KmsKeyProvider(ROLES, client=client), stubber, metadata["Arn"]


def test_each_key_is_created_once_with_08s_parameters(provider, ids, create_calls, kms):
    assert (ids.transport, ids.at_rest) == (f"{VAULT_ID}:t1", f"{VAULT_ID}:r1")
    assert provider.create_vault_keys(VAULT_ID) == ids
    assert KmsKeyProvider(ROLES, client=kms).create_vault_keys(VAULT_ID) == ids  # a fresh process too
    assert len(create_calls) == 2
    for call, kid, spec in zip(
        create_calls, (ids.transport, ids.at_rest), ("RSA_3072", "SYMMETRIC_DEFAULT"), strict=True
    ):
        assert call["KeySpec"] == spec
        assert call["KeyUsage"] == "ENCRYPT_DECRYPT"
        assert call["Origin"] == "AWS_KMS"
        assert call["MultiRegion"] is False
        assert call["BypassPolicyLockoutSafetyCheck"] is True
        assert call["Description"] == f"identity-vault {kid}"
        assert call["Tags"] == [{"TagKey": "identity-vault:kid", "TagValue": kid}]
    aliases = {a["AliasName"]: a["TargetKeyId"] for a in kms.list_aliases()["Aliases"] if "TargetKeyId" in a}
    assert set(aliases) >= {f"alias/identity-vault/{VAULT_ID}/t1", f"alias/identity-vault/{VAULT_ID}/r1"}
    assert len(kms.list_keys()["Keys"]) == 2


@pytest.mark.parametrize(("kind", "table"), [("t", TRANSPORT_TABLE), ("r", AT_REST_TABLE)])
def test_each_key_policy_read_back_matches_08s_table(provider, ids, kms, kind, table):
    kid = ids.transport if kind == "t" else ids.at_rest
    arn = kms.describe_key(KeyId=alias_name(kid))["KeyMetadata"]["Arn"]
    policy = json.loads(kms.get_key_policy(KeyId=arn, PolicyName="default")["Policy"])
    for principal, expected in table.items():
        assert granted(policy, principal) == expected, principal
    denies = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
    assert denies == [
        {
            "Sid": "NobodyGrantsOrReEncrypts",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": ["kms:CreateGrant", "kms:ReEncryptFrom", "kms:ReEncryptTo"],
            "Resource": "*",
        }
    ]
    assert not any("*" in action for s in policy["Statement"] for action in s["Action"])


def test_an_at_rest_policy_names_only_its_own_vault(provider, kms):
    other = provider.create_vault_keys(OTHER_VAULT_ID)
    arn = kms.describe_key(KeyId=alias_name(other.at_rest))["KeyMetadata"]["Arn"]
    policy = json.loads(kms.get_key_policy(KeyId=arn, PolicyName="default")["Policy"])
    rule = granted(policy, WORKER)["kms:GenerateDataKey"]
    assert rule["StringEquals"] == {"kms:EncryptionContext:vault_id": OTHER_VAULT_ID}


def test_the_transport_key_is_rsa_3072_spki_der(provider, ids):
    public = serialization.load_der_public_key(provider.transport_public_key(ids.transport))
    assert isinstance(public, rsa.RSAPublicKey)
    assert public.key_size == 3072


def test_a_data_key_round_trips_only_under_its_context(provider, ids):
    context = encryption_context(VAULT_ID, VAULT_KEY)
    data_key = provider.generate_data_key(ids.at_rest, context)
    assert len(data_key.plaintext) == 32
    assert provider.decrypt_data_key(ids.at_rest, data_key.wrapped, dict(reversed(context.items()))) == (
        data_key.plaintext
    )
    with pytest.raises(DecryptFailed):
        provider.decrypt_data_key(ids.at_rest, data_key.wrapped, encryption_context(VAULT_ID, VAULT_KEY + "x"))
    # What the at-rest key policy would refuse (08 §5.2) is refused before calling KMS, as locally.
    for refused in (
        {"vault_id": OTHER_VAULT_ID, "vault_key": VAULT_KEY},
        {"vault_id": VAULT_ID, "vault_key": VAULT_KEY, "extra": "pair"},
    ):
        with pytest.raises(InvalidKeyInput):
            provider.generate_data_key(ids.at_rest, refused)
        with pytest.raises(InvalidKeyInput):
            provider.decrypt_data_key(ids.at_rest, data_key.wrapped, refused)


def test_keys_are_used_only_for_their_kind(provider, ids):
    context = encryption_context(VAULT_ID, VAULT_KEY)
    with pytest.raises(UnknownKey):
        provider.generate_data_key(ids.transport, context)
    with pytest.raises(UnknownKey):
        provider.transport_public_key(ids.at_rest)
    with pytest.raises(UnknownKey):
        provider.transport_public_key(f"{VAULT_ID}:t2")
    with pytest.raises(UnknownKey):
        provider.decrypt_content_key("not a key id", b"x")
    with pytest.raises(InvalidKeyInput):
        provider.generate_data_key(ids.at_rest, {})
    with pytest.raises(InvalidKeyInput):
        provider.create_key(f"{VAULT_ID}:t0")


def test_an_alias_naming_the_wrong_key_is_corrupt(provider, kms):
    # A symmetric key behind a transport alias: what an admin's mistaken UpdateAlias would leave.
    arn = kms.create_key(Description=key_description(f"{VAULT_ID}:t1"))["KeyMetadata"]["Arn"]
    kms.create_alias(AliasName=alias_name(f"{VAULT_ID}:t1"), TargetKeyId=arn)
    with pytest.raises(CorruptKey):
        provider.transport_public_key(f"{VAULT_ID}:t1")
    with pytest.raises(CorruptKey):
        provider.create_key(f"{VAULT_ID}:t1")


def test_an_adopted_key_must_carry_the_policy_the_vault_writes(provider, kms):
    # A key of the right kind and description behind a vault's alias, but with KMS's default policy:
    # what someone else with CreateKey and CreateAlias in the account could leave there (08 §5.2).
    kid = f"{VAULT_ID}:t1"
    arn = kms.create_key(KeySpec="RSA_3072", KeyUsage="ENCRYPT_DECRYPT", Description=key_description(kid))[
        "KeyMetadata"
    ]["Arn"]
    kms.create_alias(AliasName=alias_name(kid), TargetKeyId=arn)
    with pytest.raises(CorruptKey):
        provider.transport_public_key(kid)
    with pytest.raises(CorruptKey):
        provider.create_key(kid)


def test_the_key_reference_is_the_verified_keys_arn(provider, ids, kms):
    arn = kms.describe_key(KeyId=alias_name(ids.at_rest))["KeyMetadata"]["Arn"]
    assert provider.key_reference(ids.at_rest) == arn


def test_a_lost_alias_race_uses_the_winners_key(provider, kms, create_calls, captured_logs):
    kid = f"{VAULT_ID}:t1"
    winner = KmsKeyProvider(ROLES, client=aws.client("kms"))

    # The winner names its key between this process's lookup and its CreateAlias.
    def winner_goes_first(**_):
        winner.create_key(kid)

    kms.meta.events.register_first("before-call.kms.CreateAlias", winner_goes_first)
    provider.create_key(kid)
    assert provider.transport_public_key(kid) == winner.transport_public_key(kid)
    assert len(create_calls) == 1 and len(kms.list_keys()["Keys"]) == 2
    events = [r["event"] for r in captured_logs.records]
    assert "kms.alias_race" in events
    captured_logs.assert_clean(*(k["KeyId"] for k in kms.list_keys()["Keys"]))


def test_a_failed_alias_is_logged_and_not_retried(captured_logs):
    kid = f"{VAULT_ID}:r1"
    client = boto3.client("kms", region_name="eu-west-1")
    stubber = Stubber(client)
    stubber.add_client_error("describe_key", service_error_code="NotFoundException")
    arn = f"arn:aws:kms:eu-west-1:{ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    stubber.add_response("create_key", {"KeyMetadata": {"KeyId": "1234abcd-12ab-34cd-56ef-1234567890ab", "Arn": arn}})
    stubber.add_client_error("create_alias", service_error_code="AccessDeniedException", service_message=arn)
    with stubber, pytest.raises(KeyServiceError) as raised:
        KmsKeyProvider(ROLES, client=client).create_key(kid)
    assert raised.value.retryable is False
    (unaliased,) = [r for r in captured_logs.records if r["event"] == "kms.key_unaliased"]
    assert (unaliased["kid"], unaliased["error_code"]) == (kid, "AccessDeniedException")
    captured_logs.assert_clean(arn)


def test_a_key_is_described_once_per_process(provider, ids, kms):
    described = []
    kms.meta.events.register("provide-client-params.kms.DescribeKey", lambda params, **_: described.append(1))
    kms.meta.events.register("provide-client-params.kms.GetKeyPolicy", lambda params, **_: described.append(2))
    provider.transport_public_key(ids.transport)
    provider.transport_public_key(ids.transport)
    assert described == []  # cached when the keys were created
    KmsKeyProvider(ROLES, client=kms).transport_public_key(ids.transport)
    assert described == [1, 2]


def test_a_content_key_is_unwrapped_by_arn_with_oaep_sha_256_only():
    kid = f"{VAULT_ID}:t1"
    provider, stubber, arn = stubbed(kid)
    sealed = os.urandom(384)
    stubber.add_response(
        "decrypt",
        {"Plaintext": b"k" * 32, "KeyId": arn, "EncryptionAlgorithm": "RSAES_OAEP_SHA_256"},
        {"CiphertextBlob": sealed, "KeyId": arn, "EncryptionAlgorithm": "RSAES_OAEP_SHA_256"},
    )
    stubber.add_client_error("decrypt", service_error_code="InvalidCiphertextException", service_message=arn)
    with stubber:
        assert provider.decrypt_content_key(kid, sealed) == b"k" * 32
        with pytest.raises(DecryptFailed) as raised:
            provider.decrypt_content_key(kid, sealed)
    stubber.assert_no_pending_responses()
    assert raised.value.__cause__ is None and raised.value.__context__ is None


@pytest.mark.parametrize(
    ("error_code", "raised_type", "retryable"),
    [
        ("ThrottlingException", KeyServiceError, True),
        ("KMSInternalException", KeyServiceError, True),
        ("AccessDeniedException", KeyServiceError, False),
        ("KMSInvalidStateException", KeyServiceError, False),
        ("DisabledException", KeyServiceError, False),
        ("ValidationException", KeyServiceError, False),
        ("IncorrectKeyException", DecryptFailed, None),
        ("NotFoundException", UnknownKey, None),
    ],
)
def test_kms_errors_map_to_fixed_errors_without_kms_messages(error_code, raised_type, retryable):
    kid = f"{VAULT_ID}:r1"
    provider, stubber, arn = stubbed(kid, key_spec="SYMMETRIC_DEFAULT")
    stubber.add_client_error("decrypt", service_error_code=error_code, service_message=f"denied on {arn}")
    with stubber, pytest.raises(raised_type) as raised:
        provider.decrypt_data_key(kid, b"wrapped", encryption_context(VAULT_ID, VAULT_KEY))
    assert arn not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    if raised_type is KeyServiceError:
        assert raised.value.code == error_code
        assert raised.value.retryable is retryable
        assert str(raised.value) == "key service error"


def test_an_unreachable_kms_is_a_key_service_error():
    kid = f"{VAULT_ID}:r1"
    provider, stubber, _ = stubbed(kid, key_spec="SYMMETRIC_DEFAULT")
    with stubber:
        provider.key_reference(kid)

    def unreachable(**_):
        raise EndpointConnectionError(endpoint_url="https://kms.eu-west-1.amazonaws.com")

    provider._client.generate_data_key = unreachable
    with pytest.raises(KeyServiceError) as raised:
        provider.generate_data_key(kid, encryption_context(VAULT_ID, VAULT_KEY))
    assert raised.value.code == "connection"
    assert raised.value.retryable is True


def test_a_malformed_error_code_is_not_carried():
    assert KeyServiceError("Throttling\nException").code == "unknown"


def test_creation_is_logged_by_key_id_only(provider, kms, captured_logs):
    provider.create_vault_keys(VAULT_ID)
    created = [r for r in captured_logs.records if r["event"] == "kms.key_created"]
    assert [r["kid"] for r in created] == [f"{VAULT_ID}:t1", f"{VAULT_ID}:r1"]
    captured_logs.assert_clean(*(k["KeyId"] for k in kms.list_keys()["Keys"]))


def test_a_deployed_vault_gets_the_kms_provider():
    config = load(
        {
            "VAULT_ENVIRONMENT": "staging",
            **{name: "x" for name in ("VAULT_DB_HOST", "VAULT_DB_NAME", "VAULT_DB_USER", "VAULT_DB_PASSWORD")},
            "VAULT_DB_PORT": "5432",
            "VAULT_DB_SSLROOTCERT": "/ca.pem",
            "VAULT_INBOX_QUEUE": "i",
            "VAULT_INBOX_DLQ_QUEUE": "d",
            "VAULT_OUTBOX_QUEUE": "o",
            "VAULT_LOG_BUCKET": "b",
            **KMS_ROLE_SETTINGS,
        }
    )
    provider = get_provider(config)
    assert isinstance(provider, KmsKeyProvider)
    with pytest.raises(ValueError):
        KmsKeyProvider(None)

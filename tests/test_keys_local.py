"""The local key provider matches KMS's algorithms and failure behaviour (05 §2, §5; SP1)."""

import os
import stat

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from identity_vault.keys import (
    KMS_RSAES_OAEP_SHA_256,
    DecryptFailed,
    InvalidKeyInput,
    KeyKind,
    Kid,
    UnknownKey,
    encryption_context,
    parse_kid,
)
from identity_vault.keys.local import LocalKeyProvider, canonical_context

VAULT_ID = "vlt_" + "a" * 26
OTHER_VAULT_ID = "vlt_" + "b" * 26
VAULT_KEY = "uk-1-k3f9q2abcd-0f8fad5b-d9cb-469f-a165-70867728950e"
# What Android and the JVM produce by default: SHA-256 digest but MGF1-SHA-1 (SP1 finding 1).
JVM_DEFAULT_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None)


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


@pytest.fixture
def ids(provider):
    return provider.create_vault_keys(VAULT_ID)


def test_key_ids_follow_05(ids):
    assert ids.transport == f"{VAULT_ID}:t1"
    assert ids.at_rest == f"{VAULT_ID}:r1"


def test_creating_keys_twice_keeps_the_first(provider, ids, tmp_path):
    files = {p.name: p.read_bytes() for p in (tmp_path / "keys").iterdir()}
    assert provider.create_vault_keys(VAULT_ID) == ids
    assert {p.name: p.read_bytes() for p in (tmp_path / "keys").iterdir()} == files


def test_key_files_are_owner_only(ids, tmp_path):
    directory = tmp_path / "keys"
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    for path in directory.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert not path.name.startswith(".tmp-")


def test_a_racing_create_keeps_whichever_landed_first(provider, tmp_path):
    path = tmp_path / "keys" / "race.key"
    provider._create_once(path, b"first")
    provider._create_once(path, b"second")
    assert path.read_bytes() == b"first"
    assert [p.name for p in (tmp_path / "keys").iterdir()] == ["race.key"]


def test_a_malformed_vault_id_is_refused(provider):
    with pytest.raises(InvalidKeyInput):
        provider.create_vault_keys("vlt_not-a-vault")


@pytest.mark.parametrize("kid", [f"{VAULT_ID}:t0", f"{VAULT_ID}:x1", f"{VAULT_ID}:t01", f"{VAULT_ID}:t1\n", None])
def test_a_malformed_key_id_is_refused(provider, kid):
    with pytest.raises(InvalidKeyInput):
        provider.create_key(kid)


def test_a_later_key_is_created_on_its_own(provider, ids):
    provider.create_key(f"{VAULT_ID}:t2")
    second = provider.transport_public_key(f"{VAULT_ID}:t2")
    assert second != provider.transport_public_key(ids.transport)
    provider.create_key(f"{VAULT_ID}:t2")
    assert provider.transport_public_key(f"{VAULT_ID}:t2") == second


def test_a_key_id_parses_into_its_parts():
    assert parse_kid(f"{VAULT_ID}:r12") == Kid(vault_id=VAULT_ID, kind=KeyKind.AT_REST, number=12)
    assert str(parse_kid(f"{VAULT_ID}:t3")) == f"{VAULT_ID}:t3"


def test_the_transport_key_is_rsa_3072_spki_der(provider, ids):
    public = serialization.load_der_public_key(provider.transport_public_key(ids.transport))
    assert isinstance(public, rsa.RSAPublicKey)
    assert public.key_size == 3072


def test_a_content_key_sealed_with_kms_oaep_unwraps(provider, ids):
    public = serialization.load_der_public_key(provider.transport_public_key(ids.transport))
    cek = os.urandom(32)
    assert provider.decrypt_content_key(ids.transport, public.encrypt(cek, KMS_RSAES_OAEP_SHA_256)) == cek


def test_a_content_key_sealed_with_the_jvm_default_fails_as_in_kms(provider, ids):
    public = serialization.load_der_public_key(provider.transport_public_key(ids.transport))
    with pytest.raises(DecryptFailed) as raised:
        provider.decrypt_content_key(ids.transport, public.encrypt(os.urandom(32), JVM_DEFAULT_OAEP))
    assert str(raised.value) == "decrypt failed"
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


def test_garbage_and_another_vaults_key_fail(provider, ids):
    other = provider.create_vault_keys(OTHER_VAULT_ID)
    other_public = serialization.load_der_public_key(provider.transport_public_key(other.transport))
    with pytest.raises(DecryptFailed):
        provider.decrypt_content_key(ids.transport, other_public.encrypt(os.urandom(32), KMS_RSAES_OAEP_SHA_256))
    with pytest.raises(DecryptFailed):
        provider.decrypt_content_key(ids.transport, b"\x00" * 384)


def test_a_data_key_round_trips_under_its_context(provider, ids):
    context = encryption_context(VAULT_ID, VAULT_KEY)
    data_key = provider.generate_data_key(ids.at_rest, context)
    assert len(data_key.plaintext) == 32
    assert data_key.plaintext not in data_key.wrapped
    assert provider.decrypt_data_key(ids.at_rest, data_key.wrapped, dict(reversed(list(context.items())))) == (
        data_key.plaintext
    )


def test_a_data_key_fails_under_another_vault_key(provider, ids):
    data_key = provider.generate_data_key(ids.at_rest, encryption_context(VAULT_ID, VAULT_KEY))
    with pytest.raises(DecryptFailed):
        provider.decrypt_data_key(ids.at_rest, data_key.wrapped, encryption_context(VAULT_ID, VAULT_KEY + "x"))


@pytest.mark.parametrize(
    "context",
    [
        {"vault_id": OTHER_VAULT_ID, "vault_key": VAULT_KEY},
        {"vault_id": VAULT_ID},
        {"vault_id": VAULT_ID, "vault_key": VAULT_KEY, "extra": "pair"},
    ],
)
def test_a_context_the_at_rest_policy_refuses_is_refused_first(provider, ids, context):
    # KMS's key policy would refuse these (08 §5.2), so the local provider refuses them the same way.
    data_key = provider.generate_data_key(ids.at_rest, encryption_context(VAULT_ID, VAULT_KEY))
    with pytest.raises(InvalidKeyInput):
        provider.generate_data_key(ids.at_rest, context)
    with pytest.raises(InvalidKeyInput):
        provider.decrypt_data_key(ids.at_rest, data_key.wrapped, context)


def test_the_local_provider_has_no_key_reference(provider, ids):
    assert provider.key_reference(ids.at_rest) is None


def test_a_tampered_wrapped_key_fails(provider, ids):
    context = encryption_context(VAULT_ID, VAULT_KEY)
    wrapped = bytearray(provider.generate_data_key(ids.at_rest, context).wrapped)
    wrapped[-1] ^= 1
    with pytest.raises(DecryptFailed):
        provider.decrypt_data_key(ids.at_rest, bytes(wrapped), context)
    with pytest.raises(DecryptFailed):
        provider.decrypt_data_key(ids.at_rest, bytes(wrapped[:-1]), context)


def test_keys_are_used_only_for_their_kind(provider, ids):
    context = encryption_context(VAULT_ID, VAULT_KEY)
    with pytest.raises(UnknownKey):
        provider.generate_data_key(ids.transport, context)
    with pytest.raises(UnknownKey):
        provider.transport_public_key(ids.at_rest)
    with pytest.raises(UnknownKey):
        provider.transport_public_key(f"{VAULT_ID}:t2")


@pytest.mark.parametrize("context", [{}, {"vault_id": ""}, {"vault_id": 1}])
def test_an_empty_or_malformed_context_is_refused(context):
    with pytest.raises(InvalidKeyInput):
        canonical_context(context)


def test_the_canonical_context_is_order_free():
    assert canonical_context({"b": "2", "a": "1"}) == canonical_context({"a": "1", "b": "2"}) == b'{"a":"1","b":"2"}'


def test_an_imported_transport_key_must_be_rsa_3072(tmp_path):
    """Only for the scenario vectors' TEST-ONLY key; anything else is refused."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from identity_vault.keys import InvalidKeyInput

    provider = LocalKeyProvider(tmp_path / "keys")
    vault_id = "vlt_" + "f" * 26
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(InvalidKeyInput):
        provider.import_transport_key(f"{vault_id}:t1", small)
    good = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    der = good.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(InvalidKeyInput):
        provider.import_transport_key(f"{vault_id}:r1", der)
    provider.import_transport_key(f"{vault_id}:t1", der)
    public = good.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert provider.transport_public_key(f"{vault_id}:t1") == public

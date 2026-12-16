"""An entry's templates round-trip under their own data key, and open only as that entry (05 §5).

Run against both providers: the local one, and the kms one on moto (data keys are symmetric, which
moto implements for real, encryption context included).
"""

import pytest
from moto import mock_aws

from identity_vault import aws
from identity_vault.core.models import Entry, KeyRecord, Vault
from identity_vault.core.vault_keys import create_vault_keys, current_key
from identity_vault.keys import DecryptFailed, InvalidKeyInput
from identity_vault.keys.entries import NONCE_BYTES, SealedTemplates, open_templates, seal_templates
from identity_vault.keys.kms import KmsKeyProvider
from identity_vault.keys.local import LocalKeyProvider
from tests.support import ROLES

VAULT_ID = "vlt_" + "f" * 26
OTHER_VAULT_ID = "vlt_" + "g" * 26
UAID = "k3f9q2abcd"
VAULT_KEY = f"uk-1-{UAID}-0f8fad5b-d9cb-469f-a165-70867728950e"
OTHER_VAULT_KEY = f"uk-1-{UAID}-7c9e6679-7425-40de-944b-e07fc1f90ae7"
TEMPLATES = b'{"templates":"synthetic test bytes, not a template"}'
AT_REST = f"{VAULT_ID}:r1"


@pytest.fixture(params=["local", "kms"])
def provider(request, tmp_path):
    if request.param == "local":
        provider = LocalKeyProvider(tmp_path / "keys")
        provider.create_vault_keys(VAULT_ID)
        yield provider
        return
    with mock_aws():
        provider = KmsKeyProvider(ROLES, client=aws.client("kms"))
        provider.create_vault_keys(VAULT_ID)
        yield provider


def test_templates_round_trip(provider):
    sealed = seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, TEMPLATES)
    assert sealed.at_rest_kid == AT_REST
    assert len(sealed.nonce) == NONCE_BYTES
    assert TEMPLATES not in sealed.ciphertext
    assert open_templates(provider, sealed, VAULT_ID, VAULT_KEY) == TEMPLATES


def test_each_seal_has_its_own_data_key_and_nonce(provider):
    first = seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, TEMPLATES)
    second = seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, TEMPLATES)
    assert first.wrapped_data_key != second.wrapped_data_key
    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext


def test_templates_open_only_as_the_entry_they_were_sealed_as(provider):
    sealed = seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, TEMPLATES)
    with pytest.raises(DecryptFailed):
        open_templates(provider, sealed, VAULT_ID, OTHER_VAULT_KEY)
    other = seal_templates(provider, AT_REST, VAULT_ID, OTHER_VAULT_KEY, TEMPLATES)
    # Another entry's wrapped data key, nonce or ciphertext, swapped in, fails too.
    for swapped in (
        SealedTemplates(AT_REST, other.wrapped_data_key, sealed.nonce, sealed.ciphertext),
        SealedTemplates(AT_REST, sealed.wrapped_data_key, other.nonce, sealed.ciphertext),
        SealedTemplates(AT_REST, sealed.wrapped_data_key, sealed.nonce, other.ciphertext),
    ):
        with pytest.raises(DecryptFailed):
            open_templates(provider, swapped, VAULT_ID, VAULT_KEY)


def test_tampered_ciphertext_fails(provider):
    sealed = seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, TEMPLATES)
    tampered = bytearray(sealed.ciphertext)
    tampered[0] ^= 1
    with pytest.raises(DecryptFailed):
        open_templates(
            provider,
            SealedTemplates(AT_REST, sealed.wrapped_data_key, sealed.nonce, bytes(tampered)),
            VAULT_ID,
            VAULT_KEY,
        )
    with pytest.raises(DecryptFailed):
        open_templates(
            provider,
            SealedTemplates(AT_REST, sealed.wrapped_data_key, sealed.nonce[:-1], sealed.ciphertext),
            VAULT_ID,
            VAULT_KEY,
        )


@pytest.mark.parametrize(
    ("kid", "vault_id", "vault_key"),
    [
        (f"{VAULT_ID}:t1", VAULT_ID, VAULT_KEY),  # a transport key
        (f"{OTHER_VAULT_ID}:r1", VAULT_ID, VAULT_KEY),  # another vault's at-rest key
        (AT_REST, VAULT_ID, "uk-1-not-a-vault-key"),
    ],
)
def test_the_wrong_key_or_a_malformed_vault_key_is_refused(provider, kid, vault_id, vault_key):
    with pytest.raises(InvalidKeyInput):
        seal_templates(provider, kid, vault_id, vault_key, TEMPLATES)


def test_nothing_is_sealed_from_no_templates(provider):
    with pytest.raises(InvalidKeyInput):
        seal_templates(provider, AT_REST, VAULT_ID, VAULT_KEY, b"")


@pytest.mark.django_db
def test_an_entry_stored_and_read_back_opens(tmp_path):
    provider = LocalKeyProvider(tmp_path / "keys")
    create_vault_keys(VAULT_ID, provider)
    at_rest = current_key(VAULT_ID, KeyRecord.Kind.AT_REST)
    sealed = seal_templates(provider, at_rest.kid, VAULT_ID, VAULT_KEY, TEMPLATES)
    Entry.objects.create(
        vault=Vault.objects.get(vault_id=VAULT_ID),
        vault_key=VAULT_KEY,
        status=Entry.Status.ACTIVE,
        case_id="case-1",
        consent_ref="palm-consent-v1",
        enrolled_by_uaid=UAID,
        enrol_action_id=OTHER_VAULT_KEY,
        modality=Entry.Modality.PALM,
        model_sha256="a" * 64,
        hand=Entry.Hand.LEFT,
        strategy="palm.enrol.v1",
        at_rest_key=at_rest,
        wrapped_data_key=sealed.wrapped_data_key,
        nonce=sealed.nonce,
        ciphertext=sealed.ciphertext,
    )
    stored = Entry.objects.get(vault_key=VAULT_KEY)
    read_back = SealedTemplates(
        stored.at_rest_key_id, bytes(stored.wrapped_data_key), bytes(stored.nonce), bytes(stored.ciphertext)
    )
    assert open_templates(provider, read_back, VAULT_ID, stored.vault_key) == TEMPLATES

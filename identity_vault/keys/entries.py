"""An entry's template set, sealed under its own data key (05 §5).

Each entry gets a fresh AES-256 data key from the vault's at-rest key, under the encryption context
`{"vault_id", "vault_key"}`. The templates are encrypted with it by AES-256-GCM, with a random 96-bit
nonce and the vault key's ASCII bytes as additional data. The entry stores the data key only
wrapped, with the nonce, the ciphertext and the at-rest key's ID (`Entry.at_rest_key`), so an entry
opens only as the entry it was sealed as: another vault key fails both the unwrap and the tag check.

Purging an entry (V1d) removes all four together. Backups still hold them, and the at-rest key stays
live, so a purged entry can be brought back from a backup until that backup expires: hence
"unrecoverable within 10 days", not "at purge" (02 §2.13, 05 §5). Only removing the vault, which
deletes its KMS keys, makes backups unreadable.
"""

import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity_vault import ids
from identity_vault.keys import DecryptFailed, InvalidKeyInput, KeyKind, KeyProvider, encryption_context, parse_kid

NONCE_BYTES = 12


@dataclass(frozen=True)
class SealedTemplates:
    at_rest_kid: str
    wrapped_data_key: bytes
    nonce: bytes
    ciphertext: bytes


def seal_templates(
    provider: KeyProvider, at_rest_kid: str, vault_id: str, vault_key: str, templates: bytes
) -> SealedTemplates:
    _check(at_rest_kid, vault_id, vault_key)
    if not isinstance(templates, bytes) or not templates:
        raise InvalidKeyInput("no templates to seal")
    data_key = provider.generate_data_key(at_rest_kid, encryption_context(vault_id, vault_key))
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = AESGCM(data_key.plaintext).encrypt(nonce, templates, vault_key.encode("ascii"))
    return SealedTemplates(
        at_rest_kid=at_rest_kid, wrapped_data_key=data_key.wrapped, nonce=nonce, ciphertext=ciphertext
    )


def open_templates(provider: KeyProvider, sealed: SealedTemplates, vault_id: str, vault_key: str) -> bytes:
    _check(sealed.at_rest_kid, vault_id, vault_key)
    data_key = provider.decrypt_data_key(
        sealed.at_rest_kid, sealed.wrapped_data_key, encryption_context(vault_id, vault_key)
    )
    if len(sealed.nonce) != NONCE_BYTES:
        raise DecryptFailed()
    try:
        return AESGCM(data_key).decrypt(sealed.nonce, sealed.ciphertext, vault_key.encode("ascii"))
    except InvalidTag:
        raise DecryptFailed() from None


def _check(at_rest_kid: str, vault_id: str, vault_key: str) -> None:
    kid = parse_kid(at_rest_kid)
    if kid.kind is not KeyKind.AT_REST or kid.vault_id != vault_id:
        raise InvalidKeyInput("not this vault's at-rest key")
    if not ids.matches(ids.COMPOSITE_ID, vault_key):
        raise InvalidKeyInput("invalid vault key")

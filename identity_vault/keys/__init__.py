"""Key providers: the vault's only way to use transport, at-rest and data keys (05 §5).

Two providers share this interface. `local` (here) runs on a developer's machine with KMS's exact
algorithms and parameters. `kms` (V1b) calls AWS KMS in the vault account. Neither LocalStack (paid
token) nor moto (it fakes asymmetric decryption) can stand in for KMS's private-key side (SP1), so
the local provider does the real cryptography itself.

Key IDs follow 05 §1.1: `<vault_id>:t<n>` for transport keys and `<vault_id>:r<n>` for at-rest keys,
counting from 1. Errors carry fixed messages, never key material, IDs or payload bytes.
"""

import abc
import json
from collections.abc import Mapping
from dataclasses import dataclass


class KeyProviderError(Exception):
    """A key operation failed. The message is fixed text; nothing from the inputs is in it."""


class DecryptFailed(KeyProviderError):
    """Unwrapping or decrypting failed: wrong key, wrong parameters, wrong context or tampering."""

    def __init__(self) -> None:
        super().__init__("decrypt failed")


class UnknownKey(KeyProviderError):
    def __init__(self) -> None:
        super().__init__("unknown key")


@dataclass(frozen=True)
class VaultKeyIds:
    transport: str
    at_rest: str


@dataclass(frozen=True)
class DataKey:
    plaintext: bytes
    wrapped: bytes


class KeyProvider(abc.ABC):
    @abc.abstractmethod
    def create_vault_keys(self, vault_id: str) -> VaultKeyIds:
        """Creates a vault's first transport and at-rest keys. Idempotent per vault (D47)."""

    @abc.abstractmethod
    def transport_public_key(self, kid: str) -> bytes:
        """The transport key's public half as SubjectPublicKeyInfo DER."""

    @abc.abstractmethod
    def decrypt_content_key(self, kid: str, encrypted_key: bytes) -> bytes:
        """Unwraps an envelope's content key with RSAES-OAEP, SHA-256, MGF1-SHA-256 (KMS
        `RSAES_OAEP_SHA_256`). Any other padding fails, as it does in KMS (SP1 finding 1)."""

    @abc.abstractmethod
    def generate_data_key(self, kid: str, context: Mapping[str, str]) -> DataKey:
        """A fresh AES-256 data key, and that key wrapped by the at-rest key under `context`."""

    @abc.abstractmethod
    def decrypt_data_key(self, kid: str, wrapped: bytes, context: Mapping[str, str]) -> bytes:
        """Unwraps a data key. Fails unless `context` is exactly the one it was wrapped under."""


def encryption_context(vault_id: str, vault_key: str) -> dict[str, str]:
    """The KMS encryption context every entry's data key is wrapped and unwrapped under (05 §5)."""
    return {"vault_id": vault_id, "vault_key": vault_key}


def canonical_context(context: Mapping[str, str]) -> bytes:
    """A context as bytes that are equal exactly when the contexts are: sorted keys, no spaces.

    KMS matches an encryption context as an unordered set of exact string pairs. The local provider
    binds these bytes as AES-GCM additional data, so a wrong or missing pair fails the same way.
    """
    if not context or not all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in context.items()):
        raise KeyProviderError("invalid encryption context")
    return json.dumps(dict(context), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def get_provider() -> KeyProvider:
    """The provider the settings name. `local` is refused outside local (identity_vault.config)."""
    from django.conf import settings

    if settings.VAULT.key_provider == "local":
        from identity_vault.keys.local import LocalKeyProvider

        return LocalKeyProvider(settings.VAULT.local_key_dir)
    raise KeyProviderError("the kms key provider arrives with V1b")

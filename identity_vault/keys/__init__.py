"""Key providers: the vault's only way to use transport, at-rest and data keys (05 §5).

Two providers share this interface. `local` (`keys/local.py`) runs on a developer's machine with
KMS's exact algorithms and parameters. `kms` (V1b) calls AWS KMS in the vault account. Neither
LocalStack (paid token) nor moto (it fakes asymmetric decryption) can stand in for KMS's private-key
side (SP1), so the local provider does the real cryptography itself.

Key IDs follow 05 §1.1 (`ids.KID`): `<vault_id>:t<n>` for transport keys and `<vault_id>:r<n>` for
at-rest keys, counting from 1. Errors carry fixed messages, never key material, IDs or payload bytes.
"""

import abc
import enum
import re
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from identity_vault import ids

# KMS `RSAES_OAEP_SHA_256`: OAEP with SHA-256 and MGF1-SHA-256, empty label (05 §2, SP1). Phones seal
# content keys with exactly this; anything else fails to unwrap, in KMS and in the local provider.
KMS_RSAES_OAEP_SHA_256 = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
RSA_KEY_BITS = 3072
DATA_KEY_BYTES = 32

_KID = re.compile(ids.KID)


class KeyKind(enum.StrEnum):
    TRANSPORT = "t"
    AT_REST = "r"


class KeyProviderError(Exception):
    """A key operation failed. The message is fixed text; nothing from the inputs is in it."""


class InvalidKeyInput(KeyProviderError):
    """A malformed vault ID, key ID or encryption context."""


class UnknownKey(KeyProviderError):
    def __init__(self) -> None:
        super().__init__("unknown key")


class CorruptKey(KeyProviderError):
    """A stored key that isn't what its ID says (wrong algorithm or size)."""


class DecryptFailed(KeyProviderError):
    """Unwrapping or decrypting failed: wrong key, wrong parameters, wrong context or tampering."""

    def __init__(self) -> None:
        super().__init__("decrypt failed")


@dataclass(frozen=True)
class Kid:
    vault_id: str
    kind: KeyKind
    number: int

    def __str__(self) -> str:
        return f"{self.vault_id}:{self.kind}{self.number}"


def parse_kid(kid: object) -> Kid:
    """A key ID's parts. Anything that isn't a well-formed key ID is `InvalidKeyInput`."""
    match = _KID.fullmatch(kid) if isinstance(kid, str) else None
    if match is None:
        raise InvalidKeyInput("invalid key id")
    return Kid(vault_id=match["vault_id"], kind=KeyKind(match["kind"]), number=int(match["number"]))


def check_context(context: Mapping[str, str]) -> dict[str, str]:
    """An encryption context as a plain dict: one or more pairs of non-empty strings."""
    pairs = list(context.items()) if isinstance(context, Mapping) else []
    well_formed = all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in pairs)
    if not pairs or not well_formed:
        raise InvalidKeyInput("invalid encryption context")
    return dict(pairs)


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
    def create_key(self, kid: str) -> None:
        """Creates the key `kid` names, unless it exists already. Creating a key twice leaves one."""

    @abc.abstractmethod
    def transport_public_key(self, kid: str) -> bytes:
        """The transport key's public half as SubjectPublicKeyInfo DER."""

    @abc.abstractmethod
    def decrypt_content_key(self, kid: str, encrypted_key: bytes) -> bytes:
        """Unwraps an envelope's content key with `KMS_RSAES_OAEP_SHA_256`. Any other padding
        fails, as it does in KMS (SP1 finding 1)."""

    @abc.abstractmethod
    def generate_data_key(self, kid: str, context: Mapping[str, str]) -> DataKey:
        """A fresh AES-256 data key, and that key wrapped by the at-rest key under `context`."""

    @abc.abstractmethod
    def decrypt_data_key(self, kid: str, wrapped: bytes, context: Mapping[str, str]) -> bytes:
        """Unwraps a data key. Fails unless `context` is exactly the one it was wrapped under."""

    def create_vault_keys(self, vault_id: str) -> VaultKeyIds:
        """Creates a vault's first transport and at-rest keys, `t1` and `r1`. Idempotent (D47)."""
        if not ids.matches(ids.VAULT_ID, vault_id):
            raise InvalidKeyInput("invalid vault id")
        key_ids = VaultKeyIds(transport=f"{vault_id}:{KeyKind.TRANSPORT}1", at_rest=f"{vault_id}:{KeyKind.AT_REST}1")
        self.create_key(key_ids.transport)
        self.create_key(key_ids.at_rest)
        return key_ids


def encryption_context(vault_id: str, vault_key: str) -> dict[str, str]:
    """The KMS encryption context every entry's data key is wrapped and unwrapped under (05 §5)."""
    return {"vault_id": vault_id, "vault_key": vault_key}


class UnavailableProvider(KeyProviderError):
    """The configured provider isn't built yet."""


def get_provider(vault=None) -> KeyProvider:
    """The provider `vault` (default: the settings' `VAULT`) names. `local` is refused outside local
    by `config.load`, so a deployed process can't reach that branch."""
    if vault is None:
        from django.conf import settings

        vault = settings.VAULT
    if vault.key_provider == "local":
        from identity_vault.keys.local import LocalKeyProvider

        return LocalKeyProvider(vault.local_key_dir)
    raise UnavailableProvider("the kms key provider arrives with V1b")

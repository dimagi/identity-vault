"""The `local` key provider: KMS's exact algorithms, with keys in a local directory.

For development and tests only; `identity_vault.config` refuses it outside the local environment.

- **Transport keys** are RSA-3072, used only with `KMS_RSAES_OAEP_SHA_256` (05 §2, SP1). Anything
  sealed with other OAEP parameters fails here as it does in KMS.
- **At-rest keys** are AES-256. A wrapped data key is `LKv1`, a 12-byte nonce, then AES-GCM
  ciphertext and tag, with the canonical encryption context as additional data, so unwrapping under
  any other context fails, as in KMS.

Keys are generated on first use and never committed: the directory is git-ignored locally and a
named volume in compose. Each file is created owner-only and never overwritten, through a hard
link from a temporary file, so two processes creating the same key end up with one.
"""

import enum
import json
import os
import re
import secrets
import tempfile
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity_vault import ids
from identity_vault.keys import (
    KMS_RSAES_OAEP_SHA_256,
    CorruptKey,
    DataKey,
    DecryptFailed,
    InvalidKeyInput,
    KeyProvider,
    UnknownKey,
    VaultKeyIds,
)

RSA_KEY_BITS = 3072
DATA_KEY_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_WRAP_VERSION = b"LKv1"
_WRAPPED_LENGTH = len(_WRAP_VERSION) + _NONCE_BYTES + DATA_KEY_BYTES + _TAG_BYTES
_KID = re.compile(ids.KID)


class KeyKind(enum.StrEnum):
    TRANSPORT = "t"
    AT_REST = "r"


def canonical_context(context: Mapping[str, str]) -> bytes:
    """A context as bytes that are equal exactly when the contexts are: sorted keys, no spaces.

    KMS matches an encryption context as an unordered set of exact string pairs. These bytes are the
    AES-GCM additional data, so a wrong, missing or extra pair fails the same way.
    """
    pairs = list(context.items())
    well_formed = all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in pairs)
    if not pairs or not well_formed:
        raise InvalidKeyInput("invalid encryption context")
    return json.dumps(dict(pairs), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _pack(nonce: bytes, sealed: bytes) -> bytes:
    return _WRAP_VERSION + nonce + sealed


def _unpack(wrapped: bytes) -> tuple[bytes, bytes]:
    if not isinstance(wrapped, bytes) or len(wrapped) != _WRAPPED_LENGTH or not wrapped.startswith(_WRAP_VERSION):
        raise DecryptFailed()
    body = wrapped[len(_WRAP_VERSION) :]
    return body[:_NONCE_BYTES], body[_NONCE_BYTES:]


class LocalKeyProvider(KeyProvider):
    def __init__(self, directory: Path):
        self._dir = Path(directory)

    def create_vault_keys(self, vault_id: str) -> VaultKeyIds:
        if not ids.matches(ids.VAULT_ID, vault_id):
            raise InvalidKeyInput("invalid vault id")
        key_ids = VaultKeyIds(transport=f"{vault_id}:{KeyKind.TRANSPORT}1", at_rest=f"{vault_id}:{KeyKind.AT_REST}1")
        transport_path = self._path(key_ids.transport, KeyKind.TRANSPORT)
        if not transport_path.exists():
            private = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
            self._create_once(
                transport_path,
                private.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )
        at_rest_path = self._path(key_ids.at_rest, KeyKind.AT_REST)
        if not at_rest_path.exists():
            self._create_once(at_rest_path, secrets.token_bytes(DATA_KEY_BYTES))
        return key_ids

    def transport_public_key(self, kid: str) -> bytes:
        return (
            self._private_key(kid)
            .public_key()
            .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        )

    def decrypt_content_key(self, kid: str, encrypted_key: bytes) -> bytes:
        private = self._private_key(kid)
        try:
            return private.decrypt(encrypted_key, KMS_RSAES_OAEP_SHA_256)
        except (ValueError, TypeError):
            raise DecryptFailed() from None

    def generate_data_key(self, kid: str, context: Mapping[str, str]) -> DataKey:
        aad = canonical_context(context)
        plaintext = secrets.token_bytes(DATA_KEY_BYTES)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        sealed = AESGCM(self._at_rest_key(kid)).encrypt(nonce, plaintext, aad)
        return DataKey(plaintext=plaintext, wrapped=_pack(nonce, sealed))

    def decrypt_data_key(self, kid: str, wrapped: bytes, context: Mapping[str, str]) -> bytes:
        aad = canonical_context(context)
        key = self._at_rest_key(kid)
        nonce, sealed = _unpack(wrapped)
        try:
            return AESGCM(key).decrypt(nonce, sealed, aad)
        except InvalidTag:
            raise DecryptFailed() from None

    def _path(self, kid: str, kind: KeyKind) -> Path:
        match = _KID.fullmatch(kid) if isinstance(kid, str) else None
        if match is None or match["kind"] != kind:
            raise UnknownKey()
        suffix = ".pem" if kind is KeyKind.TRANSPORT else ".key"
        return self._dir / f"{match['vault_id']}.{kind}{match['number']}{suffix}"

    def _read(self, kid: str, kind: KeyKind) -> bytes:
        try:
            return self._path(kid, kind).read_bytes()
        except FileNotFoundError:
            raise UnknownKey() from None

    def _private_key(self, kid: str) -> rsa.RSAPrivateKey:
        key = serialization.load_pem_private_key(self._read(kid, KeyKind.TRANSPORT), password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != RSA_KEY_BITS:
            raise CorruptKey("transport key is not RSA-3072")
        return key

    def _at_rest_key(self, kid: str) -> bytes:
        key = self._read(kid, KeyKind.AT_REST)
        if len(key) != DATA_KEY_BYTES:
            raise CorruptKey("at-rest key is not AES-256")
        return key

    def _create_once(self, path: Path, data: bytes) -> None:
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self._dir, prefix=".tmp-")  # created owner-only (0600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another process created it first; keep theirs
        finally:
            os.unlink(tmp)

"""The `local` key provider: KMS's exact algorithms, with keys in a local directory.

For development and tests only; `identity_vault.config` refuses it outside the local environment.

- **Transport keys** are RSA-3072, used only with RSAES-OAEP, SHA-256 and MGF1-SHA-256: KMS's
  `RSAES_OAEP_SHA_256` (05 §2, SP1). Anything sealed with other OAEP parameters fails here as it
  does in KMS.
- **At-rest keys** are AES-256. A wrapped data key is `LKv1`, a 12-byte nonce, then AES-GCM
  ciphertext and tag, with the canonical encryption context as additional data, so unwrapping under
  any other context fails, as in KMS.

Keys are generated on first use and never committed: the directory is git-ignored locally and a
named volume in compose. Each file is created owner-only and never overwritten, through a hard
link from a temporary file, so two processes creating the same key end up with one.
"""

import os
import re
import secrets
import tempfile
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity_vault.keys import (
    DataKey,
    DecryptFailed,
    KeyProvider,
    KeyProviderError,
    UnknownKey,
    VaultKeyIds,
    canonical_context,
)

KMS_RSAES_OAEP_SHA_256 = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
RSA_KEY_BITS = 3072
DATA_KEY_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_WRAP_VERSION = b"LKv1"
_WRAPPED_LENGTH = len(_WRAP_VERSION) + _NONCE_BYTES + DATA_KEY_BYTES + _TAG_BYTES

_CROCKFORD = "0-9a-hjkmnp-tv-z"
_VAULT_ID = re.compile(rf"vlt_[{_CROCKFORD}]{{26}}")
_KID = re.compile(rf"(vlt_[{_CROCKFORD}]{{26}}):([tr])([1-9][0-9]{{0,5}})")


class LocalKeyProvider(KeyProvider):
    def __init__(self, directory: Path):
        self._dir = Path(directory)

    def create_vault_keys(self, vault_id: str) -> VaultKeyIds:
        if not isinstance(vault_id, str) or not _VAULT_ID.fullmatch(vault_id):
            raise KeyProviderError("invalid vault id")
        ids = VaultKeyIds(transport=f"{vault_id}:t1", at_rest=f"{vault_id}:r1")
        transport_path = self._path(ids.transport, "t")
        if not transport_path.exists():
            private = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
            self._create_once(
                transport_path,
                private.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )
        at_rest_path = self._path(ids.at_rest, "r")
        if not at_rest_path.exists():
            self._create_once(at_rest_path, secrets.token_bytes(DATA_KEY_BYTES))
        return ids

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
        return DataKey(plaintext=plaintext, wrapped=_WRAP_VERSION + nonce + sealed)

    def decrypt_data_key(self, kid: str, wrapped: bytes, context: Mapping[str, str]) -> bytes:
        aad = canonical_context(context)
        key = self._at_rest_key(kid)
        if not isinstance(wrapped, bytes) or len(wrapped) != _WRAPPED_LENGTH or not wrapped.startswith(_WRAP_VERSION):
            raise DecryptFailed()
        nonce = wrapped[len(_WRAP_VERSION) : len(_WRAP_VERSION) + _NONCE_BYTES]
        sealed = wrapped[len(_WRAP_VERSION) + _NONCE_BYTES :]
        try:
            return AESGCM(key).decrypt(nonce, sealed, aad)
        except InvalidTag:
            raise DecryptFailed() from None

    def _path(self, kid: str, kind: str) -> Path:
        match = _KID.fullmatch(kid) if isinstance(kid, str) else None
        if match is None or match.group(2) != kind:
            raise UnknownKey()
        suffix = ".pem" if kind == "t" else ".key"
        return self._dir / f"{match.group(1)}.{kind}{match.group(3)}{suffix}"

    def _read(self, kid: str, kind: str) -> bytes:
        try:
            return self._path(kid, kind).read_bytes()
        except FileNotFoundError:
            raise UnknownKey() from None

    def _private_key(self, kid: str) -> rsa.RSAPrivateKey:
        key = serialization.load_pem_private_key(self._read(kid, "t"), password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != RSA_KEY_BITS:
            raise KeyProviderError("transport key is not RSA-3072")
        return key

    def _at_rest_key(self, kid: str) -> bytes:
        key = self._read(kid, "r")
        if len(key) != DATA_KEY_BYTES:
            raise KeyProviderError("at-rest key is not AES-256")
        return key

    def _create_once(self, path: Path, data: bytes) -> None:
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self._dir, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(tmp, 0o600)
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another process created it first; keep theirs
        finally:
            os.unlink(tmp)

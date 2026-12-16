"""The `kms` key provider: AWS KMS in the vault account (V1b; 05 §5; 08 §5.2).

Each key ID names one KMS key through an alias, `alias/identity-vault/<vault_id>/<kind><n>`
(`alias_name`). KMS key IDs and ARNs stay inside the vault account (05 §5): they are never logged,
and never put in an error.

**Creating a key is idempotent through its alias.** `create_key` looks the alias up, and if it
exists, the key does. Otherwise it creates the key with 08 §5.2's policy (`policies.key_policy`) and
`BypassPolicyLockoutSafetyCheck`, since the worker mustn't be able to change the policy it writes
(D50, review B1.9), then creates the alias. The worker can't delete keys, so some keys end up with
no alias:
- a process that dies between the two calls;
- a `CreateAlias` that fails (logged as `kms.key_unaliased`);
- two processes racing for one alias (logged as `kms.alias_race`). The vault serialises key creation
  per vault in its database (`core.vault_keys`), so this needs two databases, or two self-checks,
  which create their own keys without that lock.

Such a key is never used or published. Its description and its `identity-vault:kid` tag both name
the key ID it was for. The operator role can describe it and schedule its deletion; only VaultAdmin
can read the tag.

**A key is checked before its first use** in a process, since anyone who can create keys and aliases
in the account could put a key of their own behind a vault's alias (08 §5.2). The alias's key must
be what its ID says:
- the description written at creation;
- the properties for its kind (`KEY_PROPERTIES`);
- a customer key;
- a policy that is exactly the one `policies.key_policy` writes, read back with `GetKeyPolicy`.

Its ARN is then cached, and every call names the key by ARN, never by alias. The vault also records
each key's ARN (`key_reference`), and refuses an alias that later names another key.

**Errors** map to the interface's, each with a fixed message:
- a wrong key, context or ciphertext is `DecryptFailed`;
- a missing alias or key is `UnknownKey`;
- a key that isn't what its ID says is `CorruptKey`;
- anything else, including a connection failure, is `KeyServiceError` with KMS's error code, whose
  `retryable` says whether a retry can help. KMS's own messages name ARNs and principals, so they
  never travel.
"""

import json
import logging

from botocore.exceptions import BotoCoreError, ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from identity_vault import aws, logs
from identity_vault.config import KmsRoles
from identity_vault.keys import (
    DATA_KEY_BYTES,
    RSA_KEY_BITS,
    CorruptKey,
    DataKey,
    DecryptFailed,
    InvalidKeyInput,
    KeyKind,
    KeyProvider,
    KeyServiceError,
    Kid,
    UnknownKey,
    check_entry_context,
    parse_kid,
)
from identity_vault.keys.policies import TRANSPORT_ALGORITHM, key_policy

log = logging.getLogger("identity_vault.keys.kms")
logs.register_events("kms.key_created", "kms.key_unaliased", "kms.alias_race")

ALIAS_PREFIX = "alias/identity-vault/"
KID_TAG = "identity-vault:kid"
# What each kind of key is, as CreateKey sets it and DescribeKey reports it.
KEY_PROPERTIES = {
    kind: {"KeySpec": spec, "KeyUsage": "ENCRYPT_DECRYPT", "Origin": "AWS_KMS", "MultiRegion": False}
    for kind, spec in ((KeyKind.TRANSPORT, "RSA_3072"), (KeyKind.AT_REST, "SYMMETRIC_DEFAULT"))
}
_DECRYPT_FAILURES = frozenset({"InvalidCiphertextException", "IncorrectKeyException"})


def alias_name(kid: str) -> str:
    parsed = parse_kid(kid)
    return f"{ALIAS_PREFIX}{parsed.vault_id}/{parsed.kind}{parsed.number}"


def key_description(kid: str) -> str:
    return f"identity-vault {parse_kid(kid)}"


class KmsKeyProvider(KeyProvider):
    def __init__(self, roles: KmsRoles, client=None):
        if roles is None:
            raise ValueError("the kms provider needs the key policy roles (config.KmsRoles)")
        self._roles = roles
        self._client = client
        self._arns: dict[str, str] = {}

    def create_key(self, kid: str) -> None:
        parsed = parse_kid(kid)
        try:
            self._verified_arn(parsed)
            return
        except UnknownKey:
            pass
        created = self._call(
            "create_key",
            Policy=json.dumps(key_policy(kid, self._roles), separators=(",", ":")),
            Description=key_description(kid),
            BypassPolicyLockoutSafetyCheck=True,
            Tags=[{"TagKey": KID_TAG, "TagValue": str(parsed)}],
            **KEY_PROPERTIES[parsed.kind],
        )
        log.info("kms.key_created", extra={"kid": kid})
        try:
            self._call("create_alias", AliasName=alias_name(kid), TargetKeyId=created["KeyMetadata"]["Arn"])
        except KeyServiceError as error:
            if error.code != "AlreadyExistsException":
                log.error("kms.key_unaliased", extra={"kid": kid, "error_code": error.code})
                raise
            # Another process named its key first. Use that one; this one stays unaliased (above).
            log.warning("kms.alias_race", extra={"kid": kid})
        self._verified_arn(parsed)

    def key_reference(self, kid: str) -> str | None:
        return self._verified_arn(parse_kid(kid))

    def transport_public_key(self, kid: str) -> bytes:
        response = self._call("get_public_key", KeyId=self._use(kid, KeyKind.TRANSPORT))
        if TRANSPORT_ALGORITHM not in response.get("EncryptionAlgorithms", []):
            raise CorruptKey("transport key does not offer OAEP SHA-256")
        der = response["PublicKey"]
        public = serialization.load_der_public_key(der)
        if not isinstance(public, rsa.RSAPublicKey) or public.key_size != RSA_KEY_BITS:
            raise CorruptKey("transport key is not RSA-3072")
        return der

    def decrypt_content_key(self, kid: str, encrypted_key: bytes) -> bytes:
        arn = self._use(kid, KeyKind.TRANSPORT)
        if not isinstance(encrypted_key, bytes) or not encrypted_key:
            raise DecryptFailed()
        response = self._call(
            "decrypt", CiphertextBlob=encrypted_key, KeyId=arn, EncryptionAlgorithm=TRANSPORT_ALGORITHM
        )
        return response["Plaintext"]

    def generate_data_key(self, kid: str, context) -> DataKey:
        arn = self._use(kid, KeyKind.AT_REST)
        context = check_entry_context(kid, context)
        response = self._call("generate_data_key", KeyId=arn, KeySpec="AES_256", EncryptionContext=context)
        if len(response["Plaintext"]) != DATA_KEY_BYTES:
            raise CorruptKey("data key is not AES-256")
        return DataKey(plaintext=response["Plaintext"], wrapped=response["CiphertextBlob"])

    def decrypt_data_key(self, kid: str, wrapped: bytes, context) -> bytes:
        arn = self._use(kid, KeyKind.AT_REST)
        context = check_entry_context(kid, context)
        if not isinstance(wrapped, bytes) or not wrapped:
            raise DecryptFailed()
        response = self._call(
            "decrypt",
            CiphertextBlob=wrapped,
            KeyId=arn,
            EncryptionContext=context,
            EncryptionAlgorithm="SYMMETRIC_DEFAULT",
        )
        if len(response["Plaintext"]) != DATA_KEY_BYTES:
            raise DecryptFailed()
        return response["Plaintext"]

    @property
    def _kms(self):
        if self._client is None:
            self._client = aws.client("kms")
        return self._client

    def _use(self, kid: str, kind: KeyKind) -> str:
        """The verified ARN of the key `kid` names, which must be of `kind`; otherwise `UnknownKey`."""
        try:
            parsed = parse_kid(kid)
        except InvalidKeyInput:
            raise UnknownKey() from None
        if parsed.kind is not kind:
            raise UnknownKey()
        return self._verified_arn(parsed)

    def _verified_arn(self, kid: Kid) -> str:
        """The ARN of the key behind `kid`'s alias, once that key is checked (module docstring)."""
        cached = self._arns.get(str(kid))
        if cached is not None:
            return cached
        metadata = self._call("describe_key", KeyId=alias_name(str(kid)))["KeyMetadata"]
        expected = {"Description": key_description(str(kid)), "KeyManager": "CUSTOMER", **KEY_PROPERTIES[kid.kind]}
        if any(metadata.get(name) != value for name, value in expected.items()):
            raise CorruptKey("the alias names a key that isn't what its key id says")
        policy = self._call("get_key_policy", KeyId=metadata["Arn"], PolicyName="default")["Policy"]
        try:
            written_here = json.loads(policy) == key_policy(str(kid), self._roles)
        except ValueError:
            written_here = False
        if not written_here:
            raise CorruptKey("the key's policy isn't the one the vault writes")
        self._arns[str(kid)] = metadata["Arn"]
        return metadata["Arn"]

    def _call(self, operation: str, **params) -> dict:
        """One KMS call, with its failure mapped to the interface's errors outside the `except`, so
        no KMS exception (whose message names ARNs) is chained to the error raised."""
        try:
            return getattr(self._kms, operation)(**params)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
        except BotoCoreError:
            code = "connection"
        if code in _DECRYPT_FAILURES:
            raise DecryptFailed()
        if code == "NotFoundException":
            raise UnknownKey()
        raise KeyServiceError(code)

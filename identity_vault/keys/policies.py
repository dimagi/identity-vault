"""The key policies the worker writes when it creates a vault's keys (08 §5.2; D50, review B1.9).

The worker creates keys but must never change their policies, so it creates them with
`BypassPolicyLockoutSafetyCheck` and these policies, written from reviewed code. IAM can't constrain a
policy's body, so this module is the control. Its tests compare each policy, principal by principal,
with the table below: 08 §5.2's, with the additions V1b made, which are listed under it.

A change here applies only to keys created afterwards. A key keeps the policy it was created with,
and only VaultAdmin or the root user can replace it (`PutKeyPolicy`). The worker also refuses a key
whose policy isn't exactly what this module writes (`kms.KmsKeyProvider`), so after a change, existing
keys must be updated to match, or the worker stops using them.

Each Allow statement's principal is the account, narrowed by an `aws:PrincipalArn` condition to one
role. An action then needs both this policy and the role's own IAM policy, and, unlike a role-ARN
principal, the statement survives the role being re-created. With no statement naming the account
unconditionally, IAM policies alone grant nothing on these keys.

| Action | Transport key | At-rest key |
|---|---|---|
| `Decrypt` | Worker, `RSAES_OAEP_SHA_256` only | Worker, under this vault's context |
| `GenerateDataKey` | — | Worker, under this vault's context |
| `GetPublicKey` | Worker | — |
| `DescribeKey` | Worker, operator, admins | Same |
| `GetKeyPolicy` | Worker, to check a key it adopts; admins | Same |
| `CreateAlias` | Worker, to name a key it created (IAM limits it to `alias/identity-vault/*`); admins | Same |
| `ScheduleKeyDeletion` | Operator only | Same |
| `CancelKeyDeletion` | Operator and `VaultAdmin` | Same |
| Policy, enable and disable, tags and aliases | `VaultAdmin` and the root user | Same |
| `CreateGrant`, `ReEncrypt*` | Denied to every principal | Same |

"This vault's context" means `vault_id` is this vault, `vault_key` is present, and no other context
key is: 05 §5's `{"vault_id", "vault_key"}` and nothing else.

Additions to 08 §5.2's table, all narrower than or implied by it:
- the worker's `CreateAlias`, to name each key it creates;
- the worker's `GetKeyPolicy`, read-only;
- the at-rest key's "no other context key" rule;
- the admins' `GetKeyPolicy`, `ListResourceTags` and `EnableKey`, for administering what they may
  already change;
- the root user doesn't get `CancelKeyDeletion`, as the table has it. It can grant itself anything
  through `PutKeyPolicy`.
"""

from identity_vault.config import KmsRoles
from identity_vault.keys import KeyKind, parse_kid

POLICY_VERSION = "2012-10-17"
TRANSPORT_ALGORITHM = "RSAES_OAEP_SHA_256"

# What VaultAdmin and the root user may do: administer, never use. 08 §5.2's "PutKeyPolicy,
# DisableKey, later tag and alias changes", plus reading what they administer, and re-enabling.
ADMIN_ACTIONS = (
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
OPERATOR_ACTIONS = ("kms:DescribeKey", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion")
DENIED_ACTIONS = ("kms:CreateGrant", "kms:ReEncryptFrom", "kms:ReEncryptTo")


def key_policy(kid: str, roles: KmsRoles) -> dict:
    """The policy for the key `kid` names, in the vault account `roles` describes."""
    parsed = parse_kid(kid)
    if parsed.kind is KeyKind.TRANSPORT:
        worker = [
            _allow(
                "WorkerUnwrapsContentKeys",
                roles,
                "ArnEquals",
                roles.worker,
                ["kms:Decrypt"],
                {"StringEquals": {"kms:EncryptionAlgorithm": TRANSPORT_ALGORITHM}},
            ),
            _allow(
                "WorkerReadsAndNamesTheKey",
                roles,
                "ArnEquals",
                roles.worker,
                ["kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:CreateAlias"],
            ),
        ]
    else:
        worker = [
            _allow(
                "WorkerWrapsAndUnwrapsDataKeys",
                roles,
                "ArnEquals",
                roles.worker,
                ["kms:GenerateDataKey", "kms:Decrypt"],
                {
                    "StringEquals": {"kms:EncryptionContext:vault_id": parsed.vault_id},
                    "Null": {"kms:EncryptionContext:vault_key": "false"},
                    "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["vault_id", "vault_key"]},
                },
            ),
            _allow(
                "WorkerReadsAndNamesTheKey",
                roles,
                "ArnEquals",
                roles.worker,
                ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:CreateAlias"],
            ),
        ]
    return {
        "Version": POLICY_VERSION,
        "Id": f"identity-vault-{parsed.kind}",
        "Statement": [
            *worker,
            _allow("OperatorSchedulesDeletion", roles, "ArnEquals", roles.operator, list(OPERATOR_ACTIONS)),
            _allow(
                "VaultAdminAdministers",
                roles,
                "ArnLike",
                roles.admin,
                [*ADMIN_ACTIONS, "kms:CancelKeyDeletion"],
            ),
            _allow("RootUserAdministers", roles, "ArnEquals", roles.root_user, list(ADMIN_ACTIONS)),
            {
                "Sid": "NobodyGrantsOrReEncrypts",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": list(DENIED_ACTIONS),
                "Resource": "*",
            },
        ],
    }


def _allow(
    sid: str, roles: KmsRoles, arn_operator: str, principal_arn: str, actions: list[str], conditions=None
) -> dict:
    condition = {arn_operator: {"aws:PrincipalArn": principal_arn}}
    condition.update(conditions or {})
    return {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{roles.partition}:iam::{roles.account_id}:root"},
        "Action": actions,
        "Resource": "*",
        "Condition": condition,
    }

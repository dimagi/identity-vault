"""Values several test modules share: the kms provider's roles.

The account is AWS's documentation account, never a vault account (the repository is public).
"""

from identity_vault.config import KmsRoles

ACCOUNT = "111122223333"
ROOT = f"arn:aws:iam::{ACCOUNT}:root"
WORKER = f"arn:aws:iam::{ACCOUNT}:role/identity-vault-worker"
OPERATOR = f"arn:aws:iam::{ACCOUNT}:role/identity-vault-operator"
SSO = f"arn:aws:iam::{ACCOUNT}:role/aws-reserved/sso.amazonaws.com/eu-west-1"
# Identity Center's VaultAdmin role, its 16-character suffix left to `ArnLike`.
VAULT_ADMIN = f"{SSO}/AWSReservedSSO_VaultAdmin_" + "?" * 16

KMS_ROLE_SETTINGS = {
    "VAULT_KMS_WORKER_ROLE_ARN": WORKER,
    "VAULT_KMS_OPERATOR_ROLE_ARN": OPERATOR,
    "VAULT_KMS_ADMIN_ROLE_ARN": VAULT_ADMIN,
}
ROLES = KmsRoles(partition="aws", account_id=ACCOUNT, worker=WORKER, operator=OPERATOR, admin=VAULT_ADMIN)

# Infrastructure

Everything in the vault's AWS accounts is CloudFormation in this directory. The same templates run
in both accounts, vault-staging and vault-prod, both in `eu-west-1`.

Account IDs and other infrastructure identifiers stay out of this repository. Commands look them
up from the operator's own AWS profiles instead.

Each account has three stacks:

| Stack | Template | Deployed by | Holds |
|---|---|---|---|
| `vault-bootstrap` | `bootstrap.yml` | An account admin, by hand, once | GitHub's OIDC provider, the deploy role GitHub Actions assumes, and the execution role CloudFormation uses |
| `identity-vault-core` | not yet written | The pipeline | Network, database, queues, log bucket, roles and alarms |
| `identity-vault-service` | not yet written | The pipeline | ECR, the ECS cluster and the worker service, with no load balancer and no listener |

Every merge to `main` deploys to staging. Once staging is healthy, the same image digest deploys to
prod.

## The bootstrap stack

`bootstrap.yml` creates three things:

- **GitHub's OIDC provider**, so workflows can get short-lived AWS credentials without any stored
  keys.
- **`identity-vault-github-deploy`**, the role workflows assume. In both accounts it trusts only
  workflow runs on `main`, as connect-id's deploy role does. (The dimagi org's GitHub plan doesn't
  offer deployment environments, so there is no `production` environment to trust instead.) It
  can create and run change sets on `identity-vault-*` stacks, but only as the
  execution role, and it can push images to this account's `identity-vault*` ECR repositories.
  In prod it can also read staging's, to copy the image that ran there. It can't create resources
  directly, delete stacks, or change the bootstrap stack.
- **`identity-vault-cfn-exec`**, the role CloudFormation runs the vault's stacks as. For now it has
  administrator access, minus some guardrails: it can't change the bootstrap roles or the OIDC
  provider, create IAM users or access keys, or add identity providers. The vault's threat model
  will decide how far to narrow it.

The pipeline can't change this stack. Changes to it are made by hand, by an account admin, with
the same commands as below.

## GitHub settings

Anything merged to `main` deploys to staging and then prod, and any workflow running on `main` can
assume the deploy role. So `main` is protected by two rulesets (set up 2026-12-14):

- **`main-requires-reviewed-pr`:** changes reach `main` only through pull requests, with one
  approving review and approval of the last push. Repository admins may bypass the review when
  merging a pull request, but can't push to `main` directly. The bypass is for the first round of
  work, which is reviewed at checkpoints rather than per pull request; remove it once the project
  is in steady state.
- **`main-no-deletion-or-force-push`:** no one, admins included, can delete `main` or force-push
  to it.

Required status checks join the first ruleset once CI exists.

## Deploying the bootstrap stack

With an admin profile for each account:

```bash
# vault-staging
aws cloudformation deploy --profile vault-staging --region eu-west-1 \
  --stack-name vault-bootstrap --template-file infra/bootstrap.yml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Environment=staging \
  --tags project=identity-vault environment=staging
aws cloudformation update-termination-protection --profile vault-staging --region eu-west-1 \
  --stack-name vault-bootstrap --enable-termination-protection

# vault-prod: also names vault-staging, whose images prod copies
VAULT_STAGING_ACCOUNT_ID=$(aws sts get-caller-identity --profile vault-staging \
  --query Account --output text)
aws cloudformation deploy --profile vault-prod --region eu-west-1 \
  --stack-name vault-bootstrap --template-file infra/bootstrap.yml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Environment=prod SourceImageAccountId="$VAULT_STAGING_ACCOUNT_ID" \
  --tags project=identity-vault environment=prod
aws cloudformation update-termination-protection --profile vault-prod --region eu-west-1 \
  --stack-name vault-bootstrap --enable-termination-protection
```

Check a template before deploying it:

```bash
uvx cfn-lint infra/bootstrap.yml
```

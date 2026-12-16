# Infrastructure

Everything in the vault's AWS accounts is CloudFormation in this directory. The same templates run
in both accounts, vault-staging and vault-prod, both in `eu-west-1`.

Account IDs and other infrastructure identifiers stay out of this repository. Commands look them
up from the operator's own AWS profiles instead.

Each account is planned to have three stacks. Only the bootstrap stack exists so far:

| Stack | Template | Deployed by | Holds |
|---|---|---|---|
| `vault-bootstrap` | `bootstrap.yml` | An account admin, by hand | GitHub's OIDC provider, the deploy role GitHub Actions assumes, and the execution role CloudFormation uses |
| `identity-vault-core` | not yet written | The pipeline | Network, database, queues, log bucket, roles and alarms |
| `identity-vault-service` | not yet written | The pipeline | The ECS cluster and the worker service, with no load balancer and no listener |

Where ECR lives is still open: the pipeline has to push an image before the service can start, so
the repositories may need to exist before the service stack.

**Policies written ahead of their stack.** `policies/worker-kms.json` is the worker role's KMS
permissions (V1b; 08 §5.1), for the core stack to attach through `Fn::Sub`, unchanged. The worker
may create keys only with V1b's conditions (lockout bypass, `AWS_KMS` origin, single region, the two
key specs), name them under `alias/identity-vault/`, and use them as the key policies allow. It may
never schedule deletion, disable a key or change a key policy. `tests/test_infra_policies.py` pins
the document to those conditions and to what the kms provider sends.

Its statements name every key in the account (`key/*`, and `*` for creating and tagging). What limits
the worker to vault keys, and to tagging only while it creates one, is the vault keys' own policies
(`identity_vault/keys/policies.py`), which name the worker only on vault keys and never grant it
`TagResource`. So any other customer-managed key in a vault account needs a key policy that doesn't
hand its permissions to IAM, or the worker could use that key too.

The plan is that every merge to `main` deploys to staging, and once staging is healthy the same
image digest deploys to prod. So far `.github/workflows/deploy.yml` only checks that a run on
`main` can assume the staging deploy role. It reads the role's ARN from the repository secret
`VAULT_STAGING_DEPLOY_ROLE_ARN` and masks the account ID, so the ID stays out of the repository and
isn't printed by accident. Masking doesn't stop deliberate exposure: anyone with write access can
push a branch whose workflow prints the secret in a form the masker doesn't recognise.

## The bootstrap stack

`bootstrap.yml` creates three things:

- **GitHub's OIDC provider**, so workflows get short-lived AWS credentials with no stored keys.
- **`identity-vault-github-deploy`**, the role workflows assume. In both accounts it trusts any
  workflow run on `main` of this repository, identified by GitHub's immutable subject (owner and
  repository IDs), so a rename or transfer can't hand it to another repository. It can:
  - create and run change sets on `identity-vault-*` stacks, but only as the execution role;
  - push images to its own account's `identity-vault*` ECR repositories;
  - in prod, read staging's repositories, to copy the image that ran there. Staging's repositories
    also need a repository policy that lets prod's deploy role pull; that comes with the
    repositories.

  It can't create resources directly, delete stacks, or change the bootstrap stack. That doesn't
  protect data: a change set it runs can still remove or replace resources in a vault stack, so
  the core template must protect its data itself (deletion policies, RDS deletion protection).
- **`identity-vault-cfn-exec`**, the role CloudFormation runs the vault's stacks as. For now it has
  administrator access, with guardrails that stop it changing the bootstrap roles, the OIDC
  provider or the bootstrap stack, creating IAM users or access keys, or adding identity
  providers. **The guardrails bind this role's own calls only.** A template can create a new role
  without them and act through it, so anything merged to `main` is effectively an administrator in
  the account. The vault's threat model accepts that for the proof of concept: code review on
  `main` and alerts on IAM changes stand in for a permissions boundary, which is on its hardening
  list.

Only an account admin, by hand, changes this stack.

## GitHub settings

Anything on `main` can deploy, so the repository is configured to limit what reaches `main` and
what runs there (set up 2026-12-14):

- **Ruleset `main-requires-reviewed-pr`:** changes reach `main` only through pull requests, with one
  approving review and approval of the last push. Repository admins may bypass the review when
  merging a pull request, but can't push to `main` directly. The bypass is for the first round of
  work, which is reviewed at checkpoints rather than per pull request; remove it once the project
  is in steady state.
- **Ruleset `main-no-deletion-or-force-push`:** no one, admins included, can delete `main` or
  force-push to it.
- **Actions:** workflow tokens are read-only by default, and workflows can't approve pull
  requests, so a pull request can't add a workflow that approves itself.

Required status checks join the first ruleset once CI exists.

**Rules for workflows.** Every workflow run on `main` gets a token the deploy role accepts, in both
accounts. So:

- Only the deploy workflow, triggered by a push to `main`, may request `id-token: write`.
- Never request it in a workflow triggered by `pull_request_target`, `issue_comment`, `issues`,
  `workflow_run` or `schedule`. Anyone can trigger some of these on a public repository.
- Jobs that request it run only pinned actions and the repository's own code.
- Anyone with write access can re-run an earlier run of the deploy workflow on `main`, which gets a
  fresh token. That's harmless while it only checks access; once it deploys, a re-run redeploys an
  older commit without review.

Narrowing the trust to the deploy workflow itself is still to do. AWS matches only the token's
`sub` and `aud`, so it has to go through a customised OIDC subject, and how that combines with
this repository's immutable subject is still to be checked.

## Deploying the bootstrap stack

Deploy staging's first. Deploy prod's only once the deploy workflow has run against staging, so
prod's deploy role exists only when it's needed and its permissions have been tried.

Run these from the root of a clean checkout of the reviewed `main`, with an admin profile for the
account. The commands assume profiles named `vault-staging` and `vault-prod`. Each deploy creates
a change set, shows it, and applies it only after you've read it.

```bash
PROFILE=vault-staging           # or vault-prod
ENVIRONMENT=staging             # or prod
CHANGE_SET_TYPE=CREATE          # UPDATE once the stack exists
PARAMS=(ParameterKey=Environment,ParameterValue="$ENVIRONMENT")
# prod only: name vault-staging, whose images prod copies
# PARAMS+=(ParameterKey=SourceImageAccountId,ParameterValue="$(aws sts get-caller-identity \
#   --profile vault-staging --query Account --output text)")

CHANGE_SET="bootstrap-$(date +%Y%m%d-%H%M%S)"
aws cloudformation create-change-set --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap --change-set-name "$CHANGE_SET" \
  --change-set-type "$CHANGE_SET_TYPE" --template-body file://infra/bootstrap.yml \
  --capabilities CAPABILITY_NAMED_IAM --parameters "${PARAMS[@]}"
aws cloudformation wait change-set-create-complete --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap --change-set-name "$CHANGE_SET"

# Read the changes before applying them.
aws cloudformation describe-change-set --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap --change-set-name "$CHANGE_SET" \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement]' \
  --output table

aws cloudformation execute-change-set --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap --change-set-name "$CHANGE_SET"
aws cloudformation wait stack-create-complete --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap   # stack-update-complete for an UPDATE

# After the first create only:
aws cloudformation update-termination-protection --profile "$PROFILE" --region eu-west-1 \
  --stack-name vault-bootstrap --enable-termination-protection
```

Check the template before deploying it:

```bash
uvx cfn-lint@1.63.0 infra/bootstrap.yml
```

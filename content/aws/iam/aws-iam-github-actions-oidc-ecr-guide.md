---
title: "AWS IAM OIDC & GitHub Actions to ECR: Core Concepts, Terraform/CLI/UI Setup, and Token Mechanics"
date: 2026-11-27T07:30:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "OIDC", "GitHub Actions", "ECR", "STS", "Cloud Security"]
aliases: ["/posts/aws-iam-github-actions-oidc-ecr-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A complete step-by-step guide to keyless GitHub Actions authentication to AWS ECR using OpenID Connect (OIDC): comparing sts:AssumeRole vs sts:AssumeRoleWithWebIdentity, JWT vs AWS SessionToken, OIDC discovery endpoints, and Terraform, AWS CLI, and Console UI configuration."
---

## Official Documentation References
* [AWS IAM User Guide: Creating OpenID Connect (OIDC) Identity Providers](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
* [AWS STS API Reference: AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
* [GitHub Docs: Configuring OpenID Connect in Amazon Web Services](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)

---

## 1. Why OIDC Instead of `sts:AssumeRole`?

**OIDC** stands for **OpenID Connect**—an authentication layer built on top of **OAuth 2.0** that issues signed **JSON Web Tokens (JWTs)**.

A common question is why GitHub Actions uses **OIDC** instead of normal `sts:AssumeRole`:

```text
1. sts:AssumeRole (AWS-to-AWS)
   [Input: Existing AWS Credentials] ──▶ AWS STS ──▶ [Output: Temp AWS Credentials (ASIA... + SessionToken)]

2. sts:AssumeRoleWithWebIdentity (External OIDC-to-AWS)
   [Input: GitHub OIDC JWT]          ──▶ AWS STS ──▶ [Output: Temp AWS Credentials (ASIA... + SessionToken)]
                                         (verifies JWT signature + Trust Policy first)
```

| | Normal `sts:AssumeRole` | GitHub **OIDC** (`sts:AssumeRoleWithWebIdentity`) |
| :--- | :--- | :--- |
| **Starting identity** | Already inside AWS (IAM User `AKIA...` keys, SSO session, EC2 role) | External system with **zero AWS credentials** (GitHub Actions runner) |
| **How caller proves identity** | SigV4 signature using AWS Access Key / Secret Key | Short-lived signed **OIDC JWT** from GitHub (`id-token: write`) |
| **STS API called** | `sts:AssumeRole` | `sts:AssumeRoleWithWebIdentity` |
| **Static AWS keys stored?** | Yes (if starting from an IAM User) | **None** — zero `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` in GitHub Secrets |
| **STS Output** | Temporary `ASIA...` + `SecretAccessKey` + `SessionToken` | Temporary `ASIA...` + `SecretAccessKey` + `SessionToken` |

Both APIs return the **exact same kind of output**—short-lived temporary AWS STS credentials. `sts:AssumeRoleWithWebIdentity` does **not** merely validate GitHub's token; it **verifies the OIDC JWT and issues temporary AWS role credentials** in one single STS call.

---

## 2. Demystifying Tokens, Endpoints & Trust Policies

### Why `https://token.actions.githubusercontent.com` Returns 404 in a Browser

If you open `https://token.actions.githubusercontent.com` directly in a browser, you will see **`404 page not found`**. That is completely normal.

The root URL is only the OIDC **Issuer (`iss`) identifier**, not a human-browsable webpage. When AWS IAM registers or validates the OIDC provider, it automatically appends the standard OIDC discovery paths:

* **Discovery document:** `https://token.actions.githubusercontent.com/.well-known/openid-configuration`
* **Public signing keys (JWKS):** `https://token.actions.githubusercontent.com/.well-known/jwks`

The discovery endpoint returns the issuer metadata, JWKS URI, and supported claims (`sub`, `aud`, `iss`, `repository`, `ref`, `environment`, etc.) that AWS STS uses to verify JWT signatures. In AWS IAM (Console, CLI, or Terraform), always enter the bare issuer URL **`https://token.actions.githubusercontent.com`** without `/.well-known/openid-configuration`.

### JWT vs. AWS `SessionToken`

A GitHub OIDC **JWT** and an AWS **`SessionToken`** are two different tokens used at different stages of the handshake:

```text
GitHub Actions Runner
  │  1. Requests signed OIDC JWT (header.payload.signature) from GitHub
  ▼
AWS STS (AssumeRoleWithWebIdentity)
  │  2. Verifies JWT signature via JWKS + checks Trust Policy Conditions
  │  3. Issues temporary AWS credentials (ASIA... + Secret + SessionToken)
  ▼
Amazon ECR / AWS APIs
  │  4. Accepts SigV4-signed requests using temporary STS credentials
```

* **GitHub OIDC JWT (Input / Identity Proof):**
  A 3-part Base64URL-encoded token (`header.payload.signature`) signed by GitHub's private key. The payload contains readable claims such as:
  ```json
  {
    "iss": "https://token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub": "repo:my-org/my-repo:ref:refs/heads/main",
    "exp": 1764227000
  }
  ```
  You **cannot** call `aws ecr` or `aws s3` directly with a GitHub JWT—it is only sent once to AWS STS.

* **AWS `SessionToken` (Output / AWS Authorization):**
  An opaque encrypted string (for example `IQoJb3JpZ...`) issued by AWS STS and always paired with a temporary `ASIA...` `AccessKeyId` and `SecretAccessKey`. These credentials sign actual AWS API calls (SigV4) to ECR, S3, or EKS.

### Understanding `"Federated"` and `"Condition"` in the Trust Policy

In an IAM Role Trust Policy:

```json
"Principal": {
  "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
}
```

1. **`Principal.Federated`** points to the OIDC provider resource registered inside your AWS account (`111122223333`). By itself, it tells STS: *"Trust JWTs signed by GitHub."*
2. **`Condition`** is **mandatory** to prevent any unrelated GitHub repository in the world from assuming your role:
   * `"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"` ensures the token was requested for AWS STS.
   * `"token.actions.githubusercontent.com:sub": "repo:my-org/my-repo:*"` (or `:ref:refs/heads/main`) restricts assumption to your exact GitHub repository and branch.

---

## 3. Step 1: AWS (Server-Side) Configuration

On the AWS side, pure OIDC-to-ECR requires **3 components** in the account hosting your ECR repository:
1. **OIDC Identity Provider** (`https://token.actions.githubusercontent.com`) — created once per AWS account.
2. **IAM Permissions Policy** granting ECR login (`ecr:GetAuthorizationToken`) and image push actions.
3. **IAM Role (`GitHubActionsECRPushRole`)** whose Trust Policy allows your GitHub repository via `sts:AssumeRoleWithWebIdentity`.

Choose **one** of the three setup methods below.

### Method A: Terraform (Minimal Pure OIDC)

```hcl
data "aws_caller_identity" "current" {}

# 1. GitHub OIDC Provider (once per AWS account)
module "iam_github_oidc_provider" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-github-oidc-provider"
  version = "~> 5.0"
}

# 2. Least-privilege ECR push policy
resource "aws_iam_policy" "ecr_push" {
  name = "ECRPushPolicy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:PutImage",
          "ecr:InitiateLayerUpload",
          "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload"
        ]
        Resource = "arn:aws:ecr:${var.aws_region}:${data.aws_caller_identity.current.account_id}:repository/${var.ecr_repo_name}"
      }
    ]
  })
}

# 3. IAM Role trusted by your GitHub repository
module "iam_github_oidc_role" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-github-oidc-role"
  version = "~> 5.0"

  name = "GitHubActionsECRPushRole"

  # Module prepends "repo:" automatically -> repo:my-org/my-repo:*
  subjects = [
    "${var.github_owner}/${var.github_repo}:*"
  ]

  policies = {
    ECRPush = aws_iam_policy.ecr_push.arn
  }
}

output "github_actions_role_arn" {
  value = module.iam_github_oidc_role.arn
}
```

### Method B: AWS CLI

Set your variables first:

```bash
AWS_PROFILE=my-sso-admin-profile
AWS_REGION=ap-southeast-2
GITHUB_OWNER=my-org
GITHUB_REPO=my-repo
ECR_REPO=my-ecr-repo
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text --profile "$AWS_PROFILE")
```

1. **Create the OIDC Provider:**
   ```bash
   aws iam create-open-id-connect-provider \
     --url https://token.actions.githubusercontent.com \
     --client-id-list sts.amazonaws.com \
     --profile "$AWS_PROFILE"
   ```

2. **Create `GitHubActionsECRPushRole` with the Trust Policy:**
   ```bash
   cat << EOF > trust-policy.json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "Federated": "arn:aws:iam::${ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
         },
         "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {
           "StringEquals": {
             "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
           },
           "StringLike": {
             "token.actions.githubusercontent.com:sub": "repo:${GITHUB_OWNER}/${GITHUB_REPO}:*"
           }
         }
       }
     ]
   }
   EOF

   aws iam create-role \
     --role-name GitHubActionsECRPushRole \
     --assume-role-policy-document file://trust-policy.json \
     --profile "$AWS_PROFILE"
   ```

3. **Attach the ECR Push Policy:**
   ```bash
   cat << EOF > ecr-push-policy.json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": ["ecr:GetAuthorizationToken"],
         "Resource": "*"
       },
       {
         "Effect": "Allow",
         "Action": [
           "ecr:BatchCheckLayerAvailability",
           "ecr:GetDownloadUrlForLayer",
           "ecr:BatchGetImage",
           "ecr:PutImage",
           "ecr:InitiateLayerUpload",
           "ecr:UploadLayerPart",
           "ecr:CompleteLayerUpload"
         ],
         "Resource": "arn:aws:ecr:${AWS_REGION}:${ACCOUNT_ID}:repository/${ECR_REPO}"
       }
     ]
   }
   EOF

   aws iam put-role-policy \
     --role-name GitHubActionsECRPushRole \
     --policy-name ECRPushPolicy \
     --policy-document file://ecr-push-policy.json \
     --profile "$AWS_PROFILE"
   ```

4. **Retrieve the Role ARN** for GitHub Actions:
   ```bash
   aws iam get-role --role-name GitHubActionsECRPushRole --query 'Role.Arn' --output text --profile "$AWS_PROFILE"
   ```

### Method C: AWS Console UI

1. **Add the OIDC Provider:**
   * Open **IAM Console** $\rightarrow$ **Identity providers** $\rightarrow$ **Add provider**.
   * Choose **OpenID Connect**.
   * **Provider URL:** `https://token.actions.githubusercontent.com`
   * **Audience:** `sts.amazonaws.com`
   * Click **Add provider**.
2. **Create the Role:**
   * Go to **IAM Console** $\rightarrow$ **Roles** $\rightarrow$ **Create role**.
   * Trusted entity type: **Web identity**.
   * **Identity provider:** `token.actions.githubusercontent.com`
   * **Audience:** `sts.amazonaws.com`
   * **GitHub organization:** `my-org`
   * **GitHub repository:** `my-repo` (optionally set **GitHub branch** to `main`).
3. **Attach Permissions & Save:**
   * Click **Create policy** with the least-privilege ECR JSON above (or attach `AmazonEC2ContainerRegistryPowerUser` for quick testing).
   * Name the role `GitHubActionsECRPushRole`, click **Create role**, and copy its **ARN**.

---

## 4. Step 2: GitHub Actions (Client-Side) Configuration & ECR Push

### Repository Secret

In your GitHub repository:
1. Navigate to **Settings** $\rightarrow$ **Secrets and variables** $\rightarrow$ **Actions**.
2. Click **New repository secret**:
   * **Name:** `AWS_ROLE_ARN`
   * **Value:** `arn:aws:iam::111122223333:role/GitHubActionsECRPushRole`

*(Note: Unlike static IAM keys, a Role ARN is not a long-lived credential—even with the ARN, no external caller can assume the role without a valid signed JWT matching your Trust Policy `sub` claim.)*

### Workflow Configuration (`.github/workflows/ci.yml`)

```yaml
name: Build and Push to ECR

on:
  push:
    branches: [ "main" ]

env:
  AWS_REGION: ap-southeast-2
  ECR_REGISTRY: 111122223333.dkr.ecr.ap-southeast-2.amazonaws.com
  ECR_REPOSITORY: my-ecr-repo

jobs:
  push-ecr:
    runs-on: ubuntu-latest
    permissions:
      id-token: write   # Required so GitHub issues an OIDC JWT for this job
      contents: read
    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Configure AWS credentials via OIDC
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_ARN }}
          aws-region: ${{ env.AWS_REGION }}
          audience: sts.amazonaws.com

      - name: Login to Amazon ECR
        id: login-ecr
        uses: aws-actions/amazon-ecr-login@v2

      - name: Build, tag, and push image to ECR
        run: |
          IMAGE_TAG="${GITHUB_SHA::7}"
          docker build -t ${ECR_REGISTRY}/${ECR_REPOSITORY}:${IMAGE_TAG} .
          docker tag ${ECR_REGISTRY}/${ECR_REPOSITORY}:${IMAGE_TAG} ${ECR_REGISTRY}/${ECR_REPOSITORY}:latest
          docker push ${ECR_REGISTRY}/${ECR_REPOSITORY}:${IMAGE_TAG}
          docker push ${ECR_REGISTRY}/${ECR_REPOSITORY}:latest
```

### What Happens Under the Hood During the Run

1. Because `permissions: id-token: write` is set, GitHub injects `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` into the runner environment.
2. `aws-actions/configure-aws-credentials@v4` requests a signed JWT from GitHub (`audience=sts.amazonaws.com`).
3. It calls `sts:AssumeRoleWithWebIdentity` passing `--role-arn` and `--web-identity-token`.
4. AWS STS verifies the JWT signature against GitHub's JWKS, evaluates the Trust Policy `Condition`, and returns temporary `AWS_ACCESS_KEY_ID` (`ASIA...`), `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` as job environment variables.
5. `aws-actions/amazon-ecr-login@v2` uses those temporary STS credentials to call `ecr:GetAuthorizationToken` and run `docker login`, allowing `docker push` to publish the image without any static AWS keys stored in GitHub.

---
title: "AWS IAM EP04 | The 4 Guardrails (Permissions Boundary, Session Policy, SCP & RCP) and the Complete Evaluation Funnel"
date: 2026-12-27T12:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "Permissions Boundary", "Session Policy", "SCP", "RCP", "Organizations", "Cloud Security"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Episode 4 of the AWS IAM series (Policy Finale): why guardrails exist in production, hands-on single-account CLI labs for Permissions Boundaries and Session Policies, a Python multi-tenant SaaS example, production SCP and RCP CLI labs in AWS Organizations, SCP vs. RCP, and the complete IAM policy evaluation funnel."
---

## Official Documentation & Series Links
* **Previous Episodes:**
  * [AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/)
  * [AWS IAM EP02 | AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, MFA Hardening, and Session Revocation](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/)
  * [AWS IAM EP03 | Permissions Policy vs. Resource Policy: Two-Role Collision Lab, Managed Policies & 5-Second Debugging](/aws/iam/aws-iam-ep03-permissions-vs-resource-policy-explicit-deny/)
* [AWS IAM User Guide: Permissions boundaries for IAM entities](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
* [AWS IAM User Guide: Session policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session)
* [AWS Organizations User Guide: Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
* [AWS Organizations User Guide: Resource control policies (RCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)

---

## 1. The Bridge from EP03: From Grantors to Guardrails

In **EP03**, we mastered the two policy types that **actually grant permissions (Grantors)**—**Identity-based Policies** (Template A, no `Principal`) and **Resource-based Policies** (Template B, requires `Principal`)—along with the three precedence tiers (**Explicit Deny > Explicit Allow > Implicit Deny**).

That leaves the second half of the AWS IAM policy engine: **Guardrails**.

> **The Golden Rule of Every Guardrail:**
> A guardrail **NEVER grants permissions on its own**. It only draws an upper ceiling (evaluated via **intersection / AND**) or issues an **Explicit Deny**. Even if a role has `AdministratorAccess` attached, it cannot step outside its guardrails.

In **EP04**, we close out the IAM Policy series by covering all **four production guardrails**:

| Guardrail | Scope | JSON Template *(from EP03)* | Requires AWS Organizations / SSO? | Hands-On CLI Lab? |
| :--- | :--- | :--- | :--- | :--- |
| **Permissions Boundary** | Single IAM User or Role | **Template A** *(No `Principal`)* | Neither | **Yes (Lab 1 — Single Account)** |
| **Session Policy** | Single `ASIA...` STS session | **Template A** *(No `Principal`)* | Neither | **Yes (Lab 2 — Single Account)** |
| **SCP** *(Service Control Policy)* | Organization / OU / Member Account **identities** | **Template A** *(No `Principal`)* | **Organizations only** *(No SSO needed)* | **Yes (Section 5 — Organizations)** |
| **RCP** *(Resource Control Policy)* | Organization / OU / Member Account **resources** | **Template B** *(Requires `Principal`)* | **Organizations only** *(No SSO needed)* | **Yes (Section 5 — Organizations)** |

---

## 2. Guardrail #1: Permissions Boundaries (Preventing Privilege Escalation)

### Why Not Just Remove `AdministratorAccess`?

When engineers first see a Permissions Boundary demo—blocking EC2 on a role that has `AdministratorAccess`—the immediate reaction is: *"If you don't want the role to touch EC2, why attach `AdministratorAccess` in the first place?"*

In production, Permissions Boundaries exist to solve one specific dilemma: **safely delegating `iam:CreateRole` to developers and CI/CD pipelines.**

Every time a developer deploys a new **Lambda function, ECS service, or EC2 instance** via Terraform or Serverless, AWS requires a dedicated IAM Execution Role for that workload. Security teams are stuck between two bad choices:

1. **Refuse to grant `iam:CreateRole`**: Every new microservice requires a ticket to the Ops/Security team. Engineering velocity grinds to a halt.
2. **Grant `iam:CreateRole` + `iam:AttachRolePolicy` directly**: Developers can now self-serve, *but* anyone can write 5 lines of Terraform to create a new role with `AdministratorAccess` and assume it—instantly escalating from a standard developer to a full account admin (**Privilege Escalation**).

*(Note: A CI/CD pipeline that only pushes Docker images to ECR does **not** need `iam:CreateRole`—it only assumes one pre-created `GitHubECRPushRole`. You only need `iam:CreateRole` when a developer or Terraform pipeline deploys new AWS services that require their own execution roles.)*

**How Permissions Boundaries solve it:**
Security grants developers `iam:CreateRole`, with a mandatory `Condition` requiring every newly created role to attach a pre-approved boundary (e.g., `DevAppBoundary` allowing only S3, DynamoDB, and CloudWatch). Even if a developer attaches `AdministratorAccess` to their new Lambda role, the effective permissions are capped by the **intersection**:

```text
Effective Permissions = Identity Policy ∩ Permissions Boundary
```

* Must be an **AWS Managed** or **Customer Managed** policy (Inline policies cannot be used as boundaries).
* Uses **Template A** (no `Principal`).
* Attaching a boundary with **zero** Identity-based policies results in **zero permissions**.

### How It Looks in Real Production JSON

In practice, enforcing a Permissions Boundary uses **two JSON policies working together**:

**1. The Boundary Policy (`dev-app-boundary.json` — Template A, No `Principal`)**
Defines the maximum ceiling any developer-created role can ever have (S3, DynamoDB, and CloudWatch Logs only):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowedAppServicesCeiling",
      "Effect": "Allow",
      "Action": [
        "s3:*",
        "dynamodb:*",
        "logs:*"
      ],
      "Resource": "*"
    }
  ]
}
```

**2. The Developer / CI Delegation Policy (`dev-create-role-with-boundary.json`)**
Attached to the developer or Terraform role. It allows creating roles and attaching policies **only** when `DevAppBoundary` is attached, and explicitly blocks removing or editing the boundary:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCreateAndModifyRolesOnlyWithBoundary",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy"
      ],
      "Resource": "arn:aws:iam::123456789012:role/dev-*",
      "Condition": {
        "StringEquals": {
          "iam:PermissionsBoundary": "arn:aws:iam::123456789012:policy/DevAppBoundary"
        }
      }
    },
    {
      "Sid": "AllowPassDevRolesToLambda",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/dev-*",
      "Condition": {
        "StringEquals": {
          "iam:PassedToService": "lambda.amazonaws.com"
        }
      }
    },
    {
      "Sid": "DenyTamperingWithBoundary",
      "Effect": "Deny",
      "Action": [
        "iam:DeleteRolePermissionsBoundary",
        "iam:PutRolePermissionsBoundary",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:SetDefaultPolicyVersion"
      ],
      "Resource": [
        "arn:aws:iam::123456789012:role/dev-*",
        "arn:aws:iam::123456789012:policy/DevAppBoundary"
      ]
    }
  ]
}
```

---

## 3. Guardrail #2: Session Policies (Multi-Tenant Isolation Without Role Explosion)

### Why Not Just Create Another Role?

A **Session Policy** is an inline JSON policy passed dynamically inside `sts:AssumeRole --policy`. Unlike a Permissions Boundary, it is **not attached to the IAM Role itself**—the role stays untouched.

Again, the obvious question: *"If I want a session that can only read `public.txt`, why not just create a second role?"*

Because of **Role Explosion** and **Multi-Tenant SaaS Isolation**:

* Imagine a B2B SaaS platform with **5,000 enterprise tenants** storing files in a single shared S3 bucket (`/tenant-1/` through `/tenant-5000/`).
* AWS IAM has a **default quota of 1,000 roles per account**—you cannot create 5,000 tenant roles.
* Relying purely on application `if/else` checks while holding a bucket-wide role risks a single path-traversal bug leaking Tenant B's data to Tenant A.

With **Session Policies** (known in AWS SaaS architecture as the **Token Vending Machine** pattern—and also used under the hood by **AWS Transfer Family** for managed SFTP):
1. You create **1** shared role (`SaaSDataAccessRole`) with access to the whole bucket.
2. When Tenant `1024` logs in, your backend calls `sts:AssumeRole` and passes a dynamic Session Policy scoped strictly to `s3://company-saas-data/tenant-1024/*`.
3. AWS STS **cryptographically embeds that Session Policy inside the issued `SessionToken`** (which is why Session Policies have a **2,048-character limit**). Every downstream S3 request is evaluated against `Role Permissions ∩ Session Policy`.

### How It Looks in Real Application Code (Python `boto3`)

In production, engineers don't type `--policy` in a terminal—your backend code mints a scoped client in ~20 lines:

```python
import json
import boto3

ROLE_ARN = "arn:aws:iam::123456789012:role/SaaSDataAccessRole"
BUCKET_NAME = "company-saas-data"

def get_tenant_s3_client(tenant_id: str):
    # 1. Dynamically build a Session Policy restricted to this tenant's prefix
    session_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{BUCKET_NAME}/{tenant_id}/*"
            }
        ]
    }

    # 2. Mint scoped temporary ASIA... credentials via STS
    sts = boto3.client("sts")
    creds = sts.assume_role(
        RoleArn=ROLE_ARN,
        RoleSessionName=f"session-{tenant_id}",
        Policy=json.dumps(session_policy),
        DurationSeconds=3600
    )["Credentials"]

    # 3. Return an S3 client that AWS IAM physically locks to tenant_id/*
    return boto3.client(
        "s3",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

# Even if a bug accidentally requests tenant-9999/secret.txt, AWS returns AccessDenied
s3 = get_tenant_s3_client(tenant_id="tenant-1024")
obj = s3.get_object(Bucket=BUCKET_NAME, Key="tenant-1024/report.pdf")
```

> **Production Tips for Session Policies:**
> * **Never trust a client-supplied `tenant_id`**: Derive it exclusively from your verified server-side auth token (JWT/session).
> * **Cache credentials per tenant**: Calling `sts:AssumeRole` on every HTTP request adds latency and risks STS throttling. Cache credentials in memory/Redis for ~45 minutes (for 1-hour tokens).
> * **Keep simple things simple**: For uploading/downloading a single file from a browser, an **S3 Pre-signed URL** is lighter than a Session Policy. Use Session Policies for directory-level access, managed SFTP, or defense-in-depth backend isolation.

---

## 4. Complete Hands-On Lab: Permissions Boundary & Session Policy (Single-Account CLI)

Both labs run in a **single AWS account**—no AWS Organizations required—and reuse `AppBackendRole` and `dev-test` from **EP02/EP03**.

> **Prerequisites (Continuing from EP02/EP03):**
> * An admin CLI profile (`admin`) in account `123456789012`.
> * From EP02/EP03: IAM user `dev-test` (in `BackendTeam`), `AppBackendRole` (with `:root` Trust Policy), and the auto-assuming CLI profile `backend-role` (`source_profile = dev-test`, `role_arn = AppBackendRole`).
> * Bash shell (Linux / macOS / WSL / Git Bash).

### Step 0: Pre-Flight Cleanup, Variables & Auto-Assuming Profile

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE

export ADMIN_PROFILE="admin"
export CALLER_PROFILE="dev-test"
export ROLE_PROFILE="backend-role"
export REGION="us-east-1"
export ACCOUNT_ID=$(aws sts get-caller-identity --profile "${ADMIN_PROFILE}" --query Account --output text)
export ROLE_NAME="AppBackendRole"
export ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"
export BUCKET="ep04-guardrail-lab-${ACCOUNT_ID}"

# Ensure the auto-assuming profile from EP03 is configured (auto-renews STS credentials)
aws configure set source_profile "${CALLER_PROFILE}" --profile "${ROLE_PROFILE}"
aws configure set role_arn "${ROLE_ARN}" --profile "${ROLE_PROFILE}"
aws configure set region "${REGION}" --profile "${ROLE_PROFILE}"

# Verify identity switches to assumed-role/AppBackendRole automatically
aws sts get-caller-identity --profile "${ROLE_PROFILE}"
```

---

### Lab 1: Permissions Boundary — Ceiling Math + Production Delegation Lab

*(Note: Steps 1.1–1.4 use `${ADMIN_PROFILE}` with a minimal S3-only policy (`Ep04S3OnlyBoundary`) so you can observe the ceiling math fast. **Step 1.5 is the core production-level lab**—it does **not** reuse Step 1.1's S3-only boundary or variable. Instead, it creates its own dedicated `DevAppBoundary` (`s3:*`, `dynamodb:*`, `logs:*`) matching Section 2, attaches the delegation policy as a Customer Managed Policy to `AppBackendRole`, enforces `--permissions-boundary`, exercises `iam:PassRole`, and proves a live `dev-*` Lambda with `AdministratorAccess` still gets blocked from EC2 while S3, DynamoDB, and CloudWatch Logs all succeed.)*

#### 1.1 Create the S3-Only Boundary Managed Policy

```bash
cat <<'EOF' > boundary-s3-only.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowS3OnlyAsCeiling",
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": "*"
    }
  ]
}
EOF

export BOUNDARY_ARN=$(aws iam create-policy \
  --policy-name Ep04S3OnlyBoundary \
  --policy-document file://boundary-s3-only.json \
  --profile "${ADMIN_PROFILE}" \
  --query 'Policy.Arn' --output text)
```

#### 1.2 Baseline: Attach `AdministratorAccess` (No Boundary Yet)

```bash
aws iam attach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Verify via auto-assuming profile: Both S3 and EC2 succeed
aws s3 ls --profile "${ROLE_PROFILE}"
aws ec2 describe-regions --region "${REGION}" --query 'Regions[0:3].RegionName' --profile "${ROLE_PROFILE}"
```

#### 1.3 Apply the Permissions Boundary (Keep `AdministratorAccess` Attached!)

```bash
aws iam put-role-permissions-boundary \
  --role-name "${ROLE_NAME}" \
  --permissions-boundary "${BOUNDARY_ARN}" \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Result 1: S3 STILL SUCCEEDS (Admin ∩ S3Only = S3)
aws s3 ls --profile "${ROLE_PROFILE}"

# Result 2: EC2 FAILS with AccessDenied (even though AdministratorAccess is still attached!)
aws ec2 describe-regions --region "${REGION}" --profile "${ROLE_PROFILE}"
```

**Expected Output for EC2:**

```text
An error occurred (UnauthorizedOperation) when calling the DescribeRegions operation: You are not authorized to perform this operation.
```

#### 1.4 Proof That a Boundary Never Grants Permissions Alone

Detach `AdministratorAccess` so `AppBackendRole` has **only** `Ep04S3OnlyBoundary` attached:

```bash
aws iam detach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Result: S3 FAILS with AccessDenied — even though the boundary explicitly says s3:*!
aws s3 ls --profile "${ROLE_PROFILE}"
```

Clean up the boundary on `AppBackendRole` before Step 1.5 / Lab 2:

```bash
aws iam delete-role-permissions-boundary \
  --role-name "${ROLE_NAME}" \
  --profile "${ADMIN_PROFILE}"
```

#### 1.5 Production Delegation Lab: `DevAppBoundary` + Live Lambda `PassRole` Proof

This is a **core, production-level lab** (not optional). Do **not** reuse `Ep04S3OnlyBoundary` (`${BOUNDARY_ARN}`) from Step 1.1—an S3-only ceiling cannot even emit CloudWatch Logs (`logs:*`) or talk to DynamoDB (`dynamodb:*`) in a real workload.

Instead, Step 1.5 is self-contained after **Step 0**: it creates its own production boundary **`DevAppBoundary`** (`${DEV_BOUNDARY_ARN}`) matching **Section 2** (`s3:*`, `dynamodb:*`, `logs:*`), along with dedicated variables so it never collides with Step 1.1's S3-only demo.

Following our EP02/EP03 rule (**never attach business/IAM policies directly to IAM user `dev-test`**, and always use **Customer Managed Policies** on Roles), attach the delegation policy to `AppBackendRole`—plus one minimal `AllowDevLambdaFunctions` statement so `${ROLE_PROFILE}` can deploy and invoke a real `dev-*` Lambda function to prove `iam:PassRole` and `DevAppBoundary` enforcement end-to-end:

```bash
# 0. Dedicated production variables for Lab 1.5 (do NOT reuse BOUNDARY_ARN from Step 1.1)
export DEV_BOUNDARY_NAME="DevAppBoundary"
export DELEGATION_POLICY_NAME="Ep04DevRoleCreator"
export DEV_ROLE_NAME="dev-lambda-test-role"
export DEV_LAMBDA_NAME="dev-boundary-test"

# 1. Create the production Permissions Boundary matching Section 2
#    (In hardened production, narrow Resource from "*" to specific bucket/table/log-group ARNs.)
cat <<'EOF' > dev-app-boundary.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowedAppServicesCeiling",
      "Effect": "Allow",
      "Action": [
        "s3:*",
        "dynamodb:*",
        "logs:*"
      ],
      "Resource": "*"
    }
  ]
}
EOF

export DEV_BOUNDARY_ARN=$(aws iam create-policy \
  --policy-name "${DEV_BOUNDARY_NAME}" \
  --policy-document file://dev-app-boundary.json \
  --profile "${ADMIN_PROFILE}" \
  --query 'Policy.Arn' --output text)

# 2. Create a Customer Managed Policy allowing dev-* role creation ONLY with DevAppBoundary attached,
#    plus PassRole and dev-* Lambda permissions to verify the delegated role live
cat <<EOF > dev-delegation.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCreateAndModifyRolesOnlyWithBoundary",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy"
      ],
      "Resource": "arn:aws:iam::${ACCOUNT_ID}:role/dev-*",
      "Condition": {
        "StringEquals": {
          "iam:PermissionsBoundary": "${DEV_BOUNDARY_ARN}"
        }
      }
    },
    {
      "Sid": "AllowPassDevRolesToLambda",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::${ACCOUNT_ID}:role/dev-*",
      "Condition": {
        "StringEquals": {
          "iam:PassedToService": "lambda.amazonaws.com"
        }
      }
    },
    {
      "Sid": "AllowDevLambdaFunctions",
      "Effect": "Allow",
      "Action": [
        "lambda:CreateFunction",
        "lambda:GetFunction",
        "lambda:InvokeFunction",
        "lambda:DeleteFunction"
      ],
      "Resource": "arn:aws:lambda:*:${ACCOUNT_ID}:function:dev-*"
    },
    {
      "Sid": "DenyTamperingWithBoundary",
      "Effect": "Deny",
      "Action": [
        "iam:DeleteRolePermissionsBoundary",
        "iam:PutRolePermissionsBoundary",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:SetDefaultPolicyVersion"
      ],
      "Resource": [
        "arn:aws:iam::${ACCOUNT_ID}:role/dev-*",
        "${DEV_BOUNDARY_ARN}"
      ]
    }
  ]
}
EOF

export DELEGATION_POLICY_ARN=$(aws iam create-policy \
  --policy-name "${DELEGATION_POLICY_NAME}" \
  --policy-document file://dev-delegation.json \
  --profile "${ADMIN_PROFILE}" \
  --query 'Policy.Arn' --output text)

aws iam attach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"

# Minimal Lambda trust policy for the test role
cat <<'EOF' > lambda-trust.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "lambda.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

sleep 10

# Test A: Try creating a role WITHOUT --permissions-boundary -> FAILS with AccessDenied!
aws iam create-role \
  --role-name "${DEV_ROLE_NAME}" \
  --assume-role-policy-document file://lambda-trust.json \
  --profile "${ROLE_PROFILE}"

# Test A2: Try creating a role WITH a different/broader boundary (AdministratorAccess) -> FAILS with AccessDenied!
# (Proves StringEquals locks iam:PermissionsBoundary strictly to DevAppBoundary — works standalone without Step 1.1)
aws iam create-role \
  --role-name "${DEV_ROLE_NAME}-wrong" \
  --assume-role-policy-document file://lambda-trust.json \
  --permissions-boundary arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "${ROLE_PROFILE}"

# Test B: Create the same role WITH --permissions-boundary DevAppBoundary -> SUCCEEDS!
aws iam create-role \
  --role-name "${DEV_ROLE_NAME}" \
  --assume-role-policy-document file://lambda-trust.json \
  --permissions-boundary "${DEV_BOUNDARY_ARN}" \
  --profile "${ROLE_PROFILE}"

# Test C: Try removing the boundary from the role -> FAILS with Explicit Deny!
aws iam delete-role-permissions-boundary \
  --role-name "${DEV_ROLE_NAME}" \
  --profile "${ROLE_PROFILE}"
```

*(Note: Passing Step 1.1's `Ep04S3OnlyBoundary`—or any managed policy other than `${DEV_BOUNDARY_ARN}`—fails exactly like **Test A2** because `iam:PermissionsBoundary` uses `StringEquals`.)*

Now take **Test B** all the way to live execution: have `${ROLE_PROFILE}` intentionally attach `AdministratorAccess` to `${DEV_ROLE_NAME}`, package a Python Lambda that checks **S3, DynamoDB, CloudWatch Logs** (all inside `DevAppBoundary`) and **EC2** (outside `DevAppBoundary`), pass the role via `iam:PassRole`, and verify the boundary live:

```bash
# Test D (Step 1): Attach AdministratorAccess to ${DEV_ROLE_NAME} as the developer profile
# (Allowed ONLY because DevAppBoundary is attached to the role!)
aws iam attach-role-policy \
  --role-name "${DEV_ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "${ROLE_PROFILE}"

# Wait 10s for IAM propagation before Lambda assumes the role
sleep 10

# Test D (Step 2): Write a minimal Lambda testing S3 & DynamoDB (inside boundary),
# CloudWatch Logs via print() (inside boundary), and EC2 (outside boundary)
cat <<'EOF' > index.py
import json
import boto3
from botocore.exceptions import ClientError

def handler(event, context):
    result = {}

    # 1. Test S3 (inside DevAppBoundary -> SUCCEEDS)
    try:
        buckets = [b["Name"] for b in boto3.client("s3").list_buckets()["Buckets"]]
        result["s3_list_buckets"] = f"SUCCESS ({len(buckets)} buckets)"
    except ClientError as e:
        result["s3_list_buckets"] = f"DENIED: {e.response['Error']['Code']}"

    # 2. Test DynamoDB (inside DevAppBoundary -> SUCCEEDS)
    try:
        tables = boto3.client("dynamodb").list_tables()["TableNames"]
        result["dynamodb_list_tables"] = f"SUCCESS ({len(tables)} tables)"
    except ClientError as e:
        result["dynamodb_list_tables"] = f"DENIED: {e.response['Error']['Code']}"

    # 3. Test EC2 (outside DevAppBoundary -> DENIED even with AdministratorAccess)
    try:
        boto3.client("ec2").describe_instances(MaxResults=5)
        result["ec2_describe_instances"] = "SUCCESS"
    except ClientError as e:
        result["ec2_describe_instances"] = f"DENIED: {e.response['Error']['Code']}"

    # Writes to CloudWatch Logs (only works because DevAppBoundary includes logs:*)
    print(json.dumps(result))
    return result
EOF

# Package with Python's built-in zipfile module (works even if zip CLI is not installed)
python3 -m zipfile -c lambda.zip index.py

# Test D (Step 3): Deploy (--timeout 15 avoids cold-start flakiness) and invoke as ${ROLE_PROFILE}
aws lambda create-function \
  --function-name "${DEV_LAMBDA_NAME}" \
  --runtime python3.12 \
  --timeout 15 \
  --role "arn:aws:iam::${ACCOUNT_ID}:role/${DEV_ROLE_NAME}" \
  --handler index.handler \
  --zip-file fileb://lambda.zip \
  --region "${REGION}" \
  --profile "${ROLE_PROFILE}"

aws lambda wait function-active-v2 \
  --function-name "${DEV_LAMBDA_NAME}" \
  --region "${REGION}" \
  --profile "${ROLE_PROFILE}"

aws lambda invoke \
  --function-name "${DEV_LAMBDA_NAME}" \
  --region "${REGION}" \
  --profile "${ROLE_PROFILE}" \
  response.json >/dev/null && cat response.json; echo

# Verify CloudWatch Logs end-to-end (proves logs:CreateLogGroup, CreateLogStream, and PutLogEvents all work).
# CloudWatch Logs ingestion is asynchronous after a cold start, so poll briefly instead of reading once.
LOG_EVENT=""
for i in $(seq 1 10); do
  LOG_EVENT=$(aws logs filter-log-events \
    --log-group-name "/aws/lambda/${DEV_LAMBDA_NAME}" \
    --region "${REGION}" \
    --profile "${ADMIN_PROFILE}" \
    --query "events[?contains(message, 's3_list_buckets')].message" \
    --output text 2>/dev/null)
  if [ -n "${LOG_EVENT}" ]; then
    echo "${LOG_EVENT}"
    break
  fi
  sleep 3
done
if [ -z "${LOG_EVENT}" ]; then
  echo "ERROR: CloudWatch log event not found in /aws/lambda/${DEV_LAMBDA_NAME} after 30s" >&2
fi
```

**Expected Output from Lambda (`response.json`):**

```json
{"s3_list_buckets": "SUCCESS (2 buckets)", "dynamodb_list_tables": "SUCCESS (0 tables)", "ec2_describe_instances": "DENIED: UnauthorizedOperation"}
```

**Expected Output from CloudWatch Logs check (`filter-log-events`):**

```json
{"s3_list_buckets": "SUCCESS (2 buckets)", "dynamodb_list_tables": "SUCCESS (0 tables)", "ec2_describe_instances": "DENIED: UnauthorizedOperation"}
```

*(Note: `lambda:GetFunction` is included in `AllowDevLambdaFunctions` because `aws lambda wait function-active-v2` polls the `GetFunction` API. Polling `filter-log-events` avoids the async delivery race right after a cold-start invocation and proves the Lambda execution role actually delivered logs (`logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`)—which also ensures `/aws/lambda/${DEV_LAMBDA_NAME}` already exists when cleanup deletes it.)*

**Test E: Prove `lambda:CreateFunction` Still Fails Without `iam:PassRole`**

Having `lambda:CreateFunction` alone is **not** enough to deploy a Lambda function that uses an execution role—IAM separately checks `iam:PassRole` on the target role resource (`${DEV_ROLE_NAME}`). To verify this live, create a temporary `v2` of `${DELEGATION_POLICY_ARN}` with the `AllowPassDevRolesToLambda` statement removed:

```bash
# Test E (Step 1): Same delegation policy as dev-delegation.json, WITHOUT iam:PassRole
cat <<EOF > dev-delegation-nopass.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCreateAndModifyRolesOnlyWithBoundary",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy"
      ],
      "Resource": "arn:aws:iam::${ACCOUNT_ID}:role/dev-*",
      "Condition": {
        "StringEquals": {
          "iam:PermissionsBoundary": "${DEV_BOUNDARY_ARN}"
        }
      }
    },
    {
      "Sid": "AllowDevLambdaFunctions",
      "Effect": "Allow",
      "Action": [
        "lambda:CreateFunction",
        "lambda:GetFunction",
        "lambda:InvokeFunction",
        "lambda:DeleteFunction"
      ],
      "Resource": "arn:aws:lambda:*:${ACCOUNT_ID}:function:dev-*"
    },
    {
      "Sid": "DenyTamperingWithBoundary",
      "Effect": "Deny",
      "Action": [
        "iam:DeleteRolePermissionsBoundary",
        "iam:PutRolePermissionsBoundary",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:SetDefaultPolicyVersion"
      ],
      "Resource": [
        "arn:aws:iam::${ACCOUNT_ID}:role/dev-*",
        "${DEV_BOUNDARY_ARN}"
      ]
    }
  ]
}
EOF

# Test E (Step 2): Publish v2 as the default version and wait for IAM propagation
aws iam create-policy-version \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --policy-document file://dev-delegation-nopass.json \
  --set-as-default \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Test E (Step 3): Try creating a dev-* Lambda function -> FAILS on iam:PassRole!
aws lambda create-function \
  --function-name dev-nopass-test \
  --runtime python3.12 \
  --role "arn:aws:iam::${ACCOUNT_ID}:role/${DEV_ROLE_NAME}" \
  --handler index.handler \
  --zip-file fileb://lambda.zip \
  --region "${REGION}" \
  --profile "${ROLE_PROFILE}"
```

**Expected Output for Test E:**

```text
An error occurred (AccessDeniedException) when calling the CreateFunction operation: User: arn:aws:sts::123456789012:assumed-role/AppBackendRole/botocore-session-1798630719 is not authorized to perform: iam:PassRole on resource: arn:aws:iam::123456789012:role/dev-lambda-test-role because no identity-based policy allows the iam:PassRole action
```

*(Why this matters: `iam:PassRole` is what stops a caller with `lambda:CreateFunction` from attaching any privileged role they shouldn't use. Likewise, trying to pass `${DEV_ROLE_NAME}` to a non-Lambda service or passing a non-`dev-*` role to Lambda fails immediately with `AccessDeniedException`.)*

Restore `v1` as the default version and delete `v2` before moving on (otherwise `aws iam delete-policy` during cleanup fails with `DeleteConflict`):

```bash
aws iam set-default-policy-version \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --version-id v1 \
  --profile "${ADMIN_PROFILE}"

aws iam delete-policy-version \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --version-id v2 \
  --profile "${ADMIN_PROFILE}"
```

Clean up Step 1.5 before starting Lab 2:

```bash
aws lambda delete-function \
  --function-name "${DEV_LAMBDA_NAME}" \
  --region "${REGION}" \
  --profile "${ROLE_PROFILE}"

aws logs delete-log-group \
  --log-group-name "/aws/lambda/${DEV_LAMBDA_NAME}" \
  --region "${REGION}" \
  --profile "${ADMIN_PROFILE}" 2>/dev/null || true

aws iam detach-role-policy \
  --role-name "${DEV_ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "${ADMIN_PROFILE}"
aws iam delete-role \
  --role-name "${DEV_ROLE_NAME}" \
  --profile "${ADMIN_PROFILE}"

aws iam detach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"
aws iam delete-policy \
  --policy-arn "${DELEGATION_POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"

aws iam delete-policy \
  --policy-arn "${DEV_BOUNDARY_ARN}" \
  --profile "${ADMIN_PROFILE}"

rm -f dev-app-boundary.json dev-delegation.json dev-delegation-nopass.json lambda-trust.json index.py lambda.zip response.json
```

---

### Lab 2: Session Policy — Scoped Access Without Touching the Role

#### 2.1 Create Test Bucket (`public.txt` + `secret.txt`) and Attach S3 Read-Only to the Role

```bash
aws s3 mb "s3://${BUCKET}" --region "${REGION}" --profile "${ADMIN_PROFILE}"
echo "public-info=hello" > public.txt
echo "prod-db-password=top-secret" > secret.txt
aws s3 cp public.txt "s3://${BUCKET}/public.txt" --profile "${ADMIN_PROFILE}"
aws s3 cp secret.txt "s3://${BUCKET}/secret.txt" --profile "${ADMIN_PROFILE}"

aws iam attach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess \
  --profile "${ADMIN_PROFILE}"

sleep 10
```

#### 2.2 Write a Dynamic Session Policy Allowing Only `public.txt`

```bash
cat <<EOF > session-public-only.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyAllowPublicFile",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${BUCKET}/public.txt"
    }
  ]
}
EOF
```

#### 2.3 Assume the Role with `--policy` and Test Both Files

*(Why explicit `sts assume-role` here instead of `--profile backend-role`? Because `~/.aws/config` auto-assuming profiles cannot pass a dynamic inline `--policy` (Session Policy) at runtime—so minting a scoped session token requires calling `sts:AssumeRole --policy` explicitly.)*

```bash
read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN <<< "$(aws sts assume-role \
  --role-arn "${ROLE_ARN}" \
  --role-session-name tenant-public-only \
  --policy file://session-public-only.json \
  --profile "${CALLER_PROFILE}" \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
  --output text)"
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

# Result 1: Reading public.txt SUCCEEDS
aws s3api get-object --bucket "${BUCKET}" --key public.txt out-public.txt && cat out-public.txt

# Result 2: Reading secret.txt FAILS with AccessDenied (despite AmazonS3ReadOnlyAccess on the role!)
aws s3api get-object --bucket "${BUCKET}" --key secret.txt out-secret.txt
```

**Expected Output for `secret.txt`:**

```text
An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::123456789012:assumed-role/AppBackendRole/tenant-public-only is not authorized to perform: s3:GetObject on resource: "arn:aws:s3:::ep04-guardrail-lab-123456789012/secret.txt" because no session policy allows the s3:GetObject action
```

Notice the exact AWS error message: **`because no session policy allows the s3:GetObject action`**. We never touched `AppBackendRole`—we simply embedded a ceiling into this single `SessionToken`.

---

### Step 3: Lab Cleanup

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

aws iam detach-role-policy \
  --role-name "${ROLE_NAME}" \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess \
  --profile "${ADMIN_PROFILE}"

aws iam delete-policy \
  --policy-arn "${BOUNDARY_ARN}" \
  --profile "${ADMIN_PROFILE}"

aws s3 rm "s3://${BUCKET}" --recursive --profile "${ADMIN_PROFILE}"
aws s3 rb "s3://${BUCKET}" --profile "${ADMIN_PROFILE}"

rm -f boundary-s3-only.json session-public-only.json public.txt secret.txt out-public.txt out-secret.txt
```

---

## 5. Organization-Wide Guardrails: SCP vs. RCP

Once a company grows beyond a single AWS account into **AWS Organizations**, local IAM policies are no longer enough. Two org-level guardrails sit at the very top: **SCP** (controls **identities**) and **RCP** (controls **resources**).

> **Two Common Misconceptions Cleared Up:**
> 1. **Neither SCP nor RCP requires IAM Identity Center (SSO).** They depend strictly on **AWS Organizations** and apply regardless of whether humans use IAM Users, `AssumeRole`, or SSO.
> 2. **Neither SCP nor RCP applies to the Management Account.** They only govern **Member Accounts** inside the organization (which is why you should keep production workloads out of the Management Account).

### Guardrail #3: SCP (Service Control Policy — Controlling Your People)

* **Why ordinary IAM Policies aren't enough:** Inside a member account, an account administrator (`AdministratorAccess`) or the member account's **Root User** can simply delete any local `Deny` policy. An **SCP** is enforced from *outside* the member account by AWS Organizations—no one inside the member account (not even Root) can modify or bypass it.
* **Who it restricts:** **Every** identity inside member accounts—standard IAM users, application roles, admins, and even the member account's Root User. *(Technical nuance: an SCP cannot stop Root from signing into the Console UI, but denying `*` for Root blocks every API call once logged in.)*
* **3 Exceptions:** Management Account, AWS Service-Linked Roles, and **external account callers**.

#### Production Guardrails: The SCP Golden Trio

Real enterprises do not deploy SCPs just to block an S3 bucket. In production, Organizations teams rely on **three foundational SCP guardrails** to protect against catastrophic incidents:

1. **Region Restriction:** Allow regional operations only in approved business regions (for example, `ap-southeast-2`, Sydney). This prevents developers from accidentally spinning up forgotten resources in the wrong region, stops attackers with leaked credentials from launching GPU crypto-mining instances in obscure regions, and enforces data residency compliance.
2. **Protect Audit & Organization Boundaries:** Explicitly deny `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `organizations:LeaveOrganization` so a member-account administrator—or a compromised credential—cannot disable the audit black box or detach the account from Organization governance.
3. **Deny Member Account Root User:** Deny all actions when `"aws:PrincipalArn": "arn:aws:iam::*:root"` matches inside a `Condition` block. *(Important distinction: `:root` inside a `Condition` targets the email-signed-in Root User specifically, unlike `:root` in a Role Trust Policy which delegates to the entire AWS account.)* Day-to-day operations run exclusively through SSO or IAM Roles; in an extreme break-glass emergency, the Management Account can temporarily detach the SCP.

#### Hands-On SCP Lab 1: Region Restriction (`ap-southeast-2`, Sydney)

This zero-cost, zero-resource-residue CLI lab deploys a production-style **Region Restriction SCP** (Template A — no `Principal`) that locks regional AWS API calls to `ap-southeast-2` (Sydney) while allowlisting common global services via `NotAction` (IAM, Organizations, STS, Route 53, CloudFront, Billing, Support, etc.) so member-account Console and global APIs continue working. *(In full enterprise deployments, expand the `NotAction` allowlist to match the complete AWS global services reference.)*

> **Lab Placeholders (Sanitized):**
> * `mgmt-admin`: CLI profile with admin access in the **Management Account** (e.g., `111122223333`).
> * `member-admin`: CLI profile with `AdministratorAccess` in a **Member Account** (e.g., `222233334444`).
> * Replace `222233334444` and profile names with your own local values when testing.

##### Step 1: Verify Organization Status & Pick a Target Member Account (Management Account)

```bash
# 1. Confirm Management Account and FeatureSet = ALL
aws organizations describe-organization --profile mgmt-admin

# 2. List accounts and pick a non-Management Member Account ID as the test target
aws organizations list-accounts --profile mgmt-admin

# 3. Check the Root ID and confirm SERVICE_CONTROL_POLICY is enabled
aws organizations list-roots --profile mgmt-admin
```

**Verify:** Confirm `FeatureSet` is `ALL` and `EnabledPolicyTypes` in `list-roots` includes `SERVICE_CONTROL_POLICY` with `Status: ENABLED`. If SCPs are not yet enabled on your Organization Root, enable them first:

```bash
aws organizations enable-policy-type \
  --root-id "<ROOT_ID_r-xxxx>" \
  --policy-type SERVICE_CONTROL_POLICY \
  --profile mgmt-admin
```

##### Step 2: Create and Attach the SCP to a Single Member Account (Smallest Blast Radius)

Save the Region Restriction policy as `scp-region-restriction.json`, create the SCP, and attach it **only to the single test Member Account** (never attach an untested SCP directly to the Root OU):

```bash
cat <<'EOF' > scp-region-restriction.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllOutsideAPSoutheast2",
      "Effect": "Deny",
      "NotAction": [
        "account:*",
        "aws-portal:*",
        "billing:*",
        "budgets:*",
        "ce:*",
        "cloudfront:*",
        "globalaccelerator:*",
        "health:*",
        "iam:*",
        "organizations:*",
        "route53:*",
        "route53domains:*",
        "s3:GetAccountPublic*",
        "s3:ListAllMyBuckets",
        "s3:PutAccountPublic*",
        "shield:*",
        "sts:*",
        "support:*",
        "trustedadvisor:*",
        "waf:*",
        "wafv2:*"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:RequestedRegion": [
            "ap-southeast-2"
          ]
        }
      }
    }
  ]
}
EOF

MEMBER_ACCOUNT_ID="222233334444"

# Create the SCP and capture its Policy ID
SCP_ID=$(aws organizations create-policy \
  --name "DenyOutsideAPSoutheast2" \
  --description "Restrict regional AWS operations to ap-southeast-2 (Sydney) only" \
  --type SERVICE_CONTROL_POLICY \
  --content file://scp-region-restriction.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

echo "Created SCP ID: ${SCP_ID}"

# Attach ONLY to the target Member Account (minimum blast radius)
aws organizations attach-policy \
  --policy-id "${SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# Verify attachment
aws organizations list-policies-for-target \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --filter SERVICE_CONTROL_POLICY \
  --profile mgmt-admin
```

**Verify:** The output lists `DenyOutsideAPSoutheast2` alongside the AWS-managed default `FullAWSAccess`.

##### Step 3: Test Allow vs. Explicit Deny as a Member Account `AdministratorAccess` Identity

Use read-only `dynamodb list-tables`—it creates **zero cloud resources**, incurs **\$0 cost**, avoids S3 bucket-name collisions, and returns an unmistakable SCP error:

```bash
# 1. Allowed region (ap-southeast-2, Sydney) -> SUCCEEDS
aws dynamodb list-tables \
  --region ap-southeast-2 \
  --profile member-admin

# 2. Disallowed region (ap-northeast-1, Tokyo) -> BLOCKED even with AdministratorAccess
aws dynamodb list-tables \
  --region ap-northeast-1 \
  --profile member-admin
```

**Expected Output:**

* `ap-southeast-2` (Sydney) returns `{"TableNames": []}` (allowed).
* `ap-northeast-1` (Tokyo) fails with an `AccessDeniedException` explicitly citing the Service Control Policy:

```text
<PASTE_REAL_OUTPUT>
```

##### Step 4: Clean Up the Lab (Management Account)

```bash
# 1. Detach the SCP from the Member Account
aws organizations detach-policy \
  --policy-id "${SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# 2. Delete the SCP
aws organizations delete-policy \
  --policy-id "${SCP_ID}" \
  --profile mgmt-admin

# 3. Remove the local JSON file
rm -f scp-region-restriction.json
```

**Verify:** Re-run `aws dynamodb list-tables --region ap-northeast-1 --profile member-admin` in the Member Account—it immediately recovers and returns `{"TableNames": []}`.

---

#### Hands-On SCP Lab 2: Protect Audit & Organization Boundaries

This lab deploys the second guardrail in the SCP Golden Trio: blocking `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `organizations:LeaveOrganization` across a Member Account. Because AWS evaluates **SCP Explicit Deny before checking whether a target resource exists**, we can prove CloudTrail protection against a non-existent trail name—creating **zero cloud resources** and incurring **\$0 cost**.

*(Reuses `MEMBER_ACCOUNT_ID="222233334444"`, `mgmt-admin`, and `member-admin` from SCP Lab 1.)*

##### Step 1: Create and Attach the Audit & Org Protection SCP (Management Account)

```bash
cat <<'EOF' > scp-protect-audit-org.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectAuditAndOrgBoundaries",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "organizations:LeaveOrganization"
      ],
      "Resource": "*"
    }
  ]
}
EOF

MEMBER_ACCOUNT_ID="222233334444"

# Create the SCP and capture its Policy ID
AUDIT_SCP_ID=$(aws organizations create-policy \
  --name "ProtectAuditAndOrgBoundaries" \
  --description "Prevent member accounts from disabling CloudTrail or leaving AWS Organizations" \
  --type SERVICE_CONTROL_POLICY \
  --content file://scp-protect-audit-org.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

echo "Created Audit/Org SCP ID: ${AUDIT_SCP_ID}"

# Attach ONLY to the target Member Account
aws organizations attach-policy \
  --policy-id "${AUDIT_SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# Verify attachment BEFORE running any leave-organization test
aws organizations list-policies-for-target \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --filter SERVICE_CONTROL_POLICY \
  --profile mgmt-admin
```

**Verify:** Confirm `ProtectAuditAndOrgBoundaries` appears in `list-policies-for-target` before proceeding to Step 2.

##### Step 2: Test Explicit Deny as a Member Account `AdministratorAccess` Identity

```bash
# 1. Try stopping a CloudTrail trail -> BLOCKED by SCP BEFORE AWS checks if the trail exists
aws cloudtrail stop-logging \
  --name "non-existent-trail-test" \
  --region ap-southeast-2 \
  --profile member-admin

# 2. Try deleting a CloudTrail trail -> BLOCKED by SCP
aws cloudtrail delete-trail \
  --name "non-existent-trail-test" \
  --region ap-southeast-2 \
  --profile member-admin

# 3. Try leaving AWS Organizations -> BLOCKED by SCP
#    (Safety note: ONLY run this after confirming ProtectAuditAndOrgBoundaries is attached!)
aws organizations leave-organization \
  --profile member-admin
```

**Expected Output:**

All three commands fail immediately with `AccessDeniedException` explicitly citing a Service Control Policy (not `TrailNotFoundException`):

```text
<PASTE_REAL_OUTPUT>
```

##### Step 3: Clean Up (Management Account)

```bash
# 1. Detach the SCP from the Member Account
aws organizations detach-policy \
  --policy-id "${AUDIT_SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# 2. Delete the SCP
aws organizations delete-policy \
  --policy-id "${AUDIT_SCP_ID}" \
  --profile mgmt-admin

# 3. Remove the local JSON file
rm -f scp-protect-audit-org.json
```

**Verify:** Re-run `aws cloudtrail stop-logging --name "non-existent-trail-test" --region ap-southeast-2 --profile member-admin`—it now passes IAM/SCP evaluation and returns `TrailNotFoundException` instead of `AccessDeniedException`. *(Do **not** re-run `leave-organization` after detaching the SCP.)*

---

#### Hands-On SCP Lab 3: Deny Member Account Root User

This lab deploys the third guardrail in the SCP Golden Trio: blocking **all API calls** made by a Member Account's Root User while leaving day-to-day IAM Roles / SSO (`member-admin`) completely unaffected.

> **Critical Policy Gotcha (`StringLike` vs. `StringEquals`):**
> Because `"arn:aws:iam::*:root"` contains a wildcard (`*`) for the account ID, you **must** use `StringLike`. If you mistakenly write `StringEquals`, AWS treats `*` as a literal character and the Deny statement will **never** match any Root User.

##### Step 1: Create and Attach the Deny-Root SCP (Management Account)

```bash
cat <<'EOF' > scp-deny-root-user.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyMemberAccountRootUser",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::*:root"
          ]
        }
      }
    }
  ]
}
EOF

MEMBER_ACCOUNT_ID="222233334444"

# Create the SCP and capture its Policy ID
ROOT_SCP_ID=$(aws organizations create-policy \
  --name "DenyMemberRootUser" \
  --description "Deny all actions by member account root users" \
  --type SERVICE_CONTROL_POLICY \
  --content file://scp-deny-root-user.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

echo "Created Deny-Root SCP ID: ${ROOT_SCP_ID}"

# Attach ONLY to the target Member Account
aws organizations attach-policy \
  --policy-id "${ROOT_SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# Verify attachment
aws organizations list-policies-for-target \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --filter SERVICE_CONTROL_POLICY \
  --profile mgmt-admin
```

##### Step 2: Verify Normal IAM Admin Still Works While Member Account Root Is Blocked

1. **Confirm day-to-day IAM / SSO Admin (`member-admin`) is NOT impacted** — proving `:root` inside `Condition` (`aws:PrincipalArn`) targets **only** the Root User, unlike `:root` in a Trust Policy:

```bash
# Both commands SUCCEED as member-admin (IAM Role / SSO / IAM User)
aws sts get-caller-identity --profile member-admin
aws dynamodb list-tables --region ap-southeast-2 --profile member-admin
```

2. **Verify Member Account Root User is blocked (Console — No Root Access Keys Needed):**
   * Do **not** create long-lived Root access keys just to test this lab.
   * Sign in to the AWS Console using the Member Account's **Root User email & password**, then open **S3**, **IAM**, or **DynamoDB** (or run `aws dynamodb list-tables --region ap-southeast-2` inside **AWS CloudShell** as Root).
   * Console sign-in loads the UI shell, but **every AWS API call** fails immediately with an Explicit Deny from the Service Control Policy:

```text
<PASTE_REAL_OUTPUT>
```

##### Step 3: Break-Glass Recovery & Clean Up (Management Account)

If a Member Account ever needs emergency Root access, the Management Account can temporarily detach the SCP at any time:

```bash
# 1. Detach the SCP from the Member Account (break-glass restore)
aws organizations detach-policy \
  --policy-id "${ROOT_SCP_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin

# 2. Delete the SCP
aws organizations delete-policy \
  --policy-id "${ROOT_SCP_ID}" \
  --profile mgmt-admin

# 3. Remove the local JSON file
rm -f scp-deny-root-user.json
```

**Verify:** Refresh the Member Account Root User console (or re-run the CloudShell command)—access is restored immediately, proving Management Account break-glass recovery.

---

### Guardrail #4: RCP (Resource Control Policy — Protecting Your Vault)

* **Why SCP isn't enough (The External Blind Spot):** SCPs only govern *your organization's identities*. Suppose a developer accidentally misconfigures an S3 bucket policy with `"Principal": "*"` (public access) or grants access to an external account. When an **external attacker or anonymous user** downloads files via the bucket URL (`https://<bucket>.s3.us-east-1.amazonaws.com/secret.txt`) or `--no-sign-request`, **that request never passes through your organization's SCP**.
* **How RCP closes the gap:** An **RCP** attaches a central, non-removable ceiling to **every supported resource** (S3, SQS, KMS, STS, Secrets Manager, etc.) across your member accounts. Every RCP uses **Template B** and requires `"Principal": "*"`.
* **Closing the EP03 loop:** In EP03, we wrote an HTTPS-only Explicit Deny on *one* S3 bucket. With an RCP, Security writes that rule **once** at the Organization level, and it automatically enforces HTTPS-only and blocks external organizations across 500 existing buckets—plus the 501st bucket created tomorrow.

#### Production RCP Labs Overview

| Lab | Production Defense | Protected Service | Core `Condition` | Accounts Needed |
| :--- | :--- | :--- | :--- | :--- |
| **RCP Lab 1** | Cross-Org Data Perimeter *(stops accidental external S3 bucket policies)* | `s3:*` | `aws:PrincipalOrgID` | 2 Orgs *(with external account)* |
| **RCP Lab 2** | Org-Wide Encryption in Transit *(blocks plaintext HTTP)* | `s3:*` | `aws:SecureTransport` | 1 Org *(zero new resources)* |
| **RCP Lab 3** | Cross-Org Entry Guardrail *(stops accidental external Role Trust Policies)* | `sts:AssumeRole` | `aws:PrincipalOrgID` | 2 Orgs *(with external account)* |

> **Shared Prerequisites & Sanitized Placeholders:**
> * `mgmt-admin`: Admin CLI profile in your **Management Account** (e.g., `111122223333`).
> * `member-admin`: Admin CLI profile in your **Member Account** (`222233334444`).
> * `external-admin`: Admin CLI profile in an **external AWS Organization account** (`999988887777`) with `s3:GetObject` and `sts:AssumeRole` permissions.
> * `ORG_ID`: Your Organization ID (`o-xxxxxxxxxx`), retrieved via `aws organizations describe-organization --query 'Organization.Id' --output text --profile mgmt-admin`.

##### Prerequisite A: Retrieve Your Organization ID (`ORG_ID`)

Run this from your Management Account (or any member account with `organizations:DescribeOrganization` permission) to get your `o-`-prefixed Organization ID and store it directly in `ORG_ID` for Labs 1 and 3:

```bash
ORG_ID=$(aws organizations describe-organization \
  --query 'Organization.Id' \
  --output text \
  --profile mgmt-admin)

echo "${ORG_ID}"
```

**Verify:** The output prints a 12-character ID like `o-xxxxxxxxxx`. *(In the AWS Console, you can also find it at **AWS Organizations → Settings → Organization ID**.)*

##### Prerequisite B: Enable RCPs & Temporarily Detach Any Pre-Existing Root RCP

1. **Enable `RESOURCE_CONTROL_POLICY` once** from the Management Account (skip if already enabled):

```bash
# Retrieve your Root ID (r-xxxx) and enable RESOURCE_CONTROL_POLICY
aws organizations list-roots --profile mgmt-admin

aws organizations enable-policy-type \
  --root-id "<ROOT_ID_r-xxxx>" \
  --policy-type RESOURCE_CONTROL_POLICY \
  --profile mgmt-admin
```

2. **Check whether your Organization Root already has a default Data Perimeter RCP attached** (for example, a landing-zone or Control Tower policy like `ManagedAccountResourceControlPolicy`). Member accounts inherit Root-level RCPs even if `list-policies-for-target --target-id 222233334444` only shows `RCPFullAWSAccess`—which will cause your baseline external-account test in **RCP Lab 1 Step 2** to fail early with a generic `403 AccessDenied`.

> **Important — Do NOT click "Disable resource control policies":**
> Disabling the RCP policy type turns off the entire RCP feature for your Organization, so you won't be able to create or attach your lab RCPs. Instead, **temporarily detach** only the pre-existing custom RCP from Root (`<ROOT_ID_r-xxxx>`), leaving `RCPFullAWSAccess` attached and the RCP feature enabled.

```bash
# 1. Inspect RCPs attached to Root (<ROOT_ID_r-xxxx>)
aws organizations list-policies-for-target \
  --target-id "<ROOT_ID_r-xxxx>" \
  --filter RESOURCE_CONTROL_POLICY \
  --profile mgmt-admin

# 2. If a custom org-wide RCP (<EXISTING_RCP_ID>) is attached, temporarily detach it before Labs 1 & 3
aws organizations detach-policy \
  --policy-id "<EXISTING_RCP_ID>" \
  --target-id "<ROOT_ID_r-xxxx>" \
  --profile mgmt-admin
```

*(Console equivalent: click the custom policy name → **Targets** tab → select **Root** → **Detach**.)*

After finishing the RCP labs, **re-attach** your original Root RCP:

```bash
aws organizations attach-policy \
  --policy-id "<EXISTING_RCP_ID>" \
  --target-id "<ROOT_ID_r-xxxx>" \
  --profile mgmt-admin
```

---

#### Hands-On RCP Lab 1: Cross-Org Data Perimeter — Block External Account S3 Access

**What this proves:** Even when a Member Account's S3 bucket policy explicitly allows an external AWS account, attaching an Organization-level RCP immediately blocks external access **without touching the bucket policy**, while keeping internal Organization access working normally.

##### Step 1: Create a Bucket and Simulate an Accidental External Bucket Policy (`member-admin`)

```bash
BUCKET="ep04-rcp-s3-lab-222233334444"
EXTERNAL_ACCOUNT_ID="999988887777"

aws s3 mb "s3://${BUCKET}" --region us-east-1 --profile member-admin
echo "internal-company-data=confidential" > data.txt
aws s3 cp data.txt "s3://${BUCKET}/data.txt" --profile member-admin

cat <<EOF > bucket-allow-external.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AccidentalExternalAccess",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::${EXTERNAL_ACCOUNT_ID}:root"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "${BUCKET}" \
  --policy file://bucket-allow-external.json \
  --profile member-admin
```

##### Step 2: Baseline — Before RCP, the External Account Reads the File (`external-admin`)

```bash
aws s3api get-object \
  --bucket "ep04-rcp-s3-lab-222233334444" \
  --key data.txt \
  stolen.txt \
  --profile external-admin && cat stolen.txt
```

**Expected Output:** Prints `internal-company-data=confidential`.

> **Troubleshooting — Getting `AccessDenied: Access Denied` at Step 2?**
> If the external account is already denied *before* you attach any lab RCP, your Organization Root (`<ROOT_ID_r-xxxx>`) likely has a default org-wide Data Perimeter RCP attached (such as `ManagedAccountResourceControlPolicy`). Member accounts inherit Root RCPs even if `list-policies-for-target` on `222233334444` only shows `RCPFullAWSAccess`, and AWS intentionally masks the RCP ARN on cross-account S3 errors as plain `Access Denied`. Follow **Prerequisite B** above to temporarily `detach-policy` from `<ROOT_ID_r-xxxx>` (do **not** disable RCPs org-wide), re-run Step 2, and re-attach it after cleanup.

##### Step 3: Attach the S3 Org Boundary RCP from the Management Account (`mgmt-admin`)

```bash
MEMBER_ACCOUNT_ID="222233334444"
ORG_ID=$(aws organizations describe-organization \
  --query 'Organization.Id' \
  --output text \
  --profile mgmt-admin)

cat <<EOF > rcp-s3-org-boundary.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceOrgDataPerimeterOnS3",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIfExists": {
          "aws:PrincipalOrgID": "${ORG_ID}"
        },
        "Bool": {
          "aws:PrincipalIsAWSService": "false"
        }
      }
    }
  ]
}
EOF

RCP_S3_ORG_ID=$(aws organizations create-policy \
  --name "EnforceS3OrgBoundary" \
  --description "Deny S3 access from principals outside the AWS Organization" \
  --type RESOURCE_CONTROL_POLICY \
  --content file://rcp-s3-org-boundary.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

aws organizations attach-policy \
  --policy-id "${RCP_S3_ORG_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin
```

##### Step 4: Verify External Account Is Blocked While Internal Member Account Succeeds

Wait ~10 seconds for propagation, then run both checks:

```bash
# 1. External account tries again -> BLOCKED (explicit deny in a resource control policy)
aws s3api get-object \
  --bucket "ep04-rcp-s3-lab-222233334444" \
  --key data.txt \
  stolen-again.txt \
  --profile external-admin

# 2. Internal member account reads the same object -> SUCCEEDS
aws s3 cp "s3://ep04-rcp-s3-lab-222233334444/data.txt" - --profile member-admin
```

**Expected Output (External Account Blocked):**

```text
<PASTE_REAL_OUTPUT>
```

##### Step 5: Clean Up RCP Lab 1

```bash
aws organizations detach-policy --policy-id "${RCP_S3_ORG_ID}" --target-id "${MEMBER_ACCOUNT_ID}" --profile mgmt-admin
aws organizations delete-policy --policy-id "${RCP_S3_ORG_ID}" --profile mgmt-admin

aws s3 rm "s3://${BUCKET}/data.txt" --profile member-admin
aws s3 rb "s3://${BUCKET}" --profile member-admin
rm -f data.txt stolen.txt stolen-again.txt bucket-allow-external.json rcp-s3-org-boundary.json
```

---

#### Hands-On RCP Lab 2: Org-Wide Encryption in Transit — Block Plaintext HTTP to S3

**What this proves:** Without modifying any bucket policy—and without needing an external account—forcing a plaintext HTTP request via `--endpoint-url http://...` gets blocked by the RCP even when called by a Member Account `AdministratorAccess` identity.

##### Step 1: Baseline — Before RCP, Both HTTPS and Plaintext HTTP Succeed (`member-admin`)

Pick any existing S3 bucket in `ap-southeast-2` (replace `<EXISTING_BUCKET>`) and confirm that **before** attaching the RCP, both HTTPS and plaintext HTTP requests succeed:

```bash
BUCKET="<EXISTING_BUCKET>"

# 1. Default HTTPS -> SUCCEEDS
aws s3api list-objects-v2 \
  --bucket "${BUCKET}" \
  --region ap-southeast-2 \
  --profile member-admin

# 2. Forced plaintext HTTP -> ALSO SUCCEEDS before RCP
aws s3api list-objects-v2 \
  --bucket "${BUCKET}" \
  --region ap-southeast-2 \
  --endpoint-url http://s3.ap-southeast-2.amazonaws.com \
  --profile member-admin
```

**Expected Output (Both Commands Before RCP):** Both return the bucket's object listing JSON:

```json
{
    "Contents": [
        {
            "Key": "data.txt",
            "LastModified": "2026-12-31T13:15:58+00:00",
            "ETag": "\"cc1972bd836380a2264d6b89716988bc\"",
            "ChecksumAlgorithm": [
                "CRC64NVME"
            ],
            "ChecksumType": "FULL_OBJECT",
            "Size": 35,
            "StorageClass": "STANDARD"
        }
    ],
    "RequestCharged": null,
    "Prefix": ""
}
```

##### Step 2: Create and Attach the S3 HTTPS-Only RCP (`mgmt-admin`)

```bash
MEMBER_ACCOUNT_ID="222233334444"

cat <<'EOF' > rcp-s3-https.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceHTTPSOnS3",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "*",
      "Condition": {
        "Bool": {
          "aws:SecureTransport": "false"
        }
      }
    }
  ]
}
EOF

RCP_HTTPS_ID=$(aws organizations create-policy \
  --name "EnforceS3HTTPS" \
  --description "Deny non-HTTPS requests to S3 resources" \
  --type RESOURCE_CONTROL_POLICY \
  --content file://rcp-s3-https.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

aws organizations attach-policy \
  --policy-id "${RCP_HTTPS_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin
```

##### Step 3: After RCP — HTTPS Succeeds While Plaintext HTTP Is Blocked (`member-admin`)

Wait ~10 seconds for propagation, then re-run both commands:

```bash
# 1. Default HTTPS -> SUCCEEDS
aws s3api list-objects-v2 \
  --bucket "${BUCKET}" \
  --region ap-southeast-2 \
  --profile member-admin

# 2. Forced plaintext HTTP -> BLOCKED (explicit deny in a resource control policy)
aws s3api list-objects-v2 \
  --bucket "${BUCKET}" \
  --region ap-southeast-2 \
  --endpoint-url http://s3.ap-southeast-2.amazonaws.com \
  --profile member-admin
```

**Expected Output (Plaintext HTTP Blocked):**

```text
<PASTE_REAL_OUTPUT>
```

##### Step 4: Clean Up RCP Lab 2

```bash
aws organizations detach-policy --policy-id "${RCP_HTTPS_ID}" --target-id "${MEMBER_ACCOUNT_ID}" --profile mgmt-admin
aws organizations delete-policy --policy-id "${RCP_HTTPS_ID}" --profile mgmt-admin
rm -f rcp-s3-https.json
```

---

#### Hands-On RCP Lab 3: Cross-Org Entry Guardrail — Block External Account `sts:AssumeRole`

**What this proves:** RCPs protect more than S3 data planes—they also guard the **STS entry point**. Even if a Member Account IAM Role's Trust Policy accidentally grants `sts:AssumeRole` to an external account, an STS Org Boundary RCP stops the external caller from minting temporary credentials.

##### Step 1: Create a Test Role Allowing an External Account (`member-admin`)

```bash
EXTERNAL_ACCOUNT_ID="999988887777"

cat <<EOF > trust-allow-external.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AccidentalExternalTrust",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::${EXTERNAL_ACCOUNT_ID}:root"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

aws iam create-role \
  --role-name ExternalTestRole \
  --assume-role-policy-document file://trust-allow-external.json \
  --profile member-admin
```

##### Step 2: Baseline — Before RCP, the External Account Assumes the Role (`external-admin`)

```bash
aws sts assume-role \
  --role-arn "arn:aws:iam::222233334444:role/ExternalTestRole" \
  --role-session-name external-test \
  --profile external-admin
```

**Expected Output:** Succeeds and returns JSON containing temporary `ASIA...` credentials. *(If blocked here before Step 3, check **Prerequisite B**—a pre-existing Root Data Perimeter RCP may already be denying cross-org `sts:*`.)*

##### Step 3: Attach the STS Org Boundary RCP (`mgmt-admin`)

```bash
MEMBER_ACCOUNT_ID="222233334444"
ORG_ID=$(aws organizations describe-organization \
  --query 'Organization.Id' \
  --output text \
  --profile mgmt-admin)

cat <<EOF > rcp-sts-org-boundary.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceOrgBoundaryOnSTS",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "sts:AssumeRole",
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIfExists": {
          "aws:PrincipalOrgID": "${ORG_ID}"
        },
        "Bool": {
          "aws:PrincipalIsAWSService": "false"
        }
      }
    }
  ]
}
EOF

RCP_STS_ORG_ID=$(aws organizations create-policy \
  --name "EnforceSTSOrgBoundary" \
  --description "Deny sts:AssumeRole from principals outside the AWS Organization" \
  --type RESOURCE_CONTROL_POLICY \
  --content file://rcp-sts-org-boundary.json \
  --query 'Policy.PolicySummary.Id' \
  --output text \
  --profile mgmt-admin)

aws organizations attach-policy \
  --policy-id "${RCP_STS_ORG_ID}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --profile mgmt-admin
```

##### Step 4: Without Touching the Trust Policy, External `AssumeRole` Is Blocked (`external-admin`)

Wait ~10 seconds for propagation, then retry:

```bash
aws sts assume-role \
  --role-arn "arn:aws:iam::222233334444:role/ExternalTestRole" \
  --role-session-name external-test-blocked \
  --profile external-admin
```

**Expected Output:** Fails with `An error occurred (AccessDenied) when calling the AssumeRole operation: ... with an explicit deny in a resource control policy`:

```text
<PASTE_REAL_OUTPUT>
```

##### Step 5: Clean Up RCP Lab 3

```bash
aws organizations detach-policy --policy-id "${RCP_STS_ORG_ID}" --target-id "${MEMBER_ACCOUNT_ID}" --profile mgmt-admin
aws organizations delete-policy --policy-id "${RCP_STS_ORG_ID}" --profile mgmt-admin

aws iam delete-role --role-name ExternalTestRole --profile member-admin
rm -f trust-allow-external.json rcp-sts-org-boundary.json
```

> **Production Quota Tip:** In real enterprise deployments, **RCP Lab 1** and **RCP Lab 3** are typically consolidated into a single RCP JSON (`"Action": ["s3:*", "sts:AssumeRole", "kms:*", "sqs:*", "secretsmanager:*"]`) to stay within AWS Organizations' quota of **4 custom RCPs per OU/account** (5 total including `RCPFullAWSAccess`). Splitting them into focused labs makes it easier to observe exactly which layer each guardrail intercepts.

### Side-by-Side: SCP vs. RCP

| Dimension | SCP *(Service Control Policy)* | RCP *(Resource Control Policy)* |
| :--- | :--- | :--- |
| **Mental Model** | **Controls your people's hands** *(Identity side)* | **Locks your vault doors** *(Resource side)* |
| **JSON Template** | **Template A** *(No `Principal`)* | **Template B** *(Requires `"Principal": "*"`)* |
| **Service Coverage** | Nearly all AWS services | Core data/access services (S3, SQS, KMS, STS, Secrets Manager, etc.) |
| **Stops External / Anonymous Callers?** | **No** *(external callers bypass your SCP)* | **Yes** *(blocks external callers even if a Bucket Policy says `Allow *`)* |
| **Applies to Management Account?** | **No** | **No** |

---

## 6. The Complete AWS Policy Map & Evaluation Funnel

Putting **EP03** and **EP04** together gives you the complete modern AWS IAM policy landscape:

| Tier | Identity Side *(Controlling People/Roles)* | Resource / Network Side *(Controlling Data/Pipes)* |
| :--- | :--- | :--- |
| **1. Org-Wide Maximum Ceiling** | **SCP** *(caps all member-account identities, including Admin & Root)* | **RCP** *(caps all member-account resources, including external callers)* |
| **2. Local Guardrails** | **Permissions Boundary** *(role/user ceiling)*<br>**Session Policy** *(single STS session ceiling)* | **VPC Endpoint Policy** *(network-pipe ceiling preventing data exfiltration—covered in our upcoming VPC series)* |
| **3. Actual Permission Grantors** | **Identity-based Policy** *(Managed / Inline)* | **Resource-based Policy** *(S3 Bucket Policy, Role Trust Policy, KMS)* |

*(Legacy note: Old S3 ACLs are disabled by default on new buckets and officially superseded by Bucket Policies.)*

### The Complete AWS IAM Policy Evaluation Funnel

```text
                       [ API Request Sent ]
                                │
                                ▼
             1. Explicit Deny in ANY policy?   ──(YES)──► ❌ DENY (Overrides everything)
                                │ NO
                                ▼
             2. Organizations SCP allows?      ──(NO)───► ❌ DENY (Org identity ceiling)
                                │ YES (or not applicable)
                                ▼
             3. Organizations RCP allows?      ──(NO)───► ❌ DENY (Org resource ceiling)
                                │ YES (or not applicable)
                                ▼
             4. Same-Account Resource Policy   ──(YES, except :root delegation
                directly allows?                  & if no guardrail blocks)──► ✅ ALLOW
                                │ NO
                                ▼
             5. Permissions Boundary allows?   ──(NO)───► ❌ DENY (Entity ceiling)
                                │ YES (or none attached)
                                ▼
             6. Session Policy allows?         ──(NO)───► ❌ DENY (Session ceiling)
                                │ YES (or none passed)
                                ▼
             7. Identity-based Policy allows?  ──(YES)──► ✅ ALLOW
                                │ NO
                                ▼
                         ❌ IMPLICIT DENY
```

---

## 7. Summary & What's Next in EP05

1. **Guardrails never grant permissions**: Permissions Boundaries, Session Policies, SCPs, and RCPs only cap maximum permissions (intersection) or issue Explicit Denies.
2. **Permissions Boundaries enable safe delegation**: Let developers run `iam:CreateRole` without risking Privilege Escalation.
3. **Session Policies prevent Role Explosion**: Dynamically scope a single shared role per tenant by embedding a policy inside the `SessionToken`.
4. **SCP controls identities; RCP controls resources**: Neither requires SSO, neither applies to the Management Account, and RCP closes SCP's external/public-access blind spot.

**Policy Series Complete!** Through EP01–EP04, we mastered Roles, STS, Trust Policies, Grantors, and Guardrails—but our labs still relied on long-lived static `AKIA...` keys on disk. In **EP05**, we eliminate static keys for good with **AWS IAM Identity Center (SSO)** and **GitHub Actions OIDC**.

---
title: "AWS IAM Permissions Boundaries, Session Policies, and Policy Evaluation Order: Hands-On Lab"
date: 2026-12-03T13:10:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "Permissions Boundary", "Session Policy", "SCP", "RCP", "Cloud Security"]
aliases: ["/posts/aws-iam-permissions-boundaries-and-evaluation-order/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Hands-on AWS IAM lab proving how Permissions Boundaries and STS Session Policies intersect with AdministratorAccess, where SCPs and RCPs fit in policy evaluation order, delegated role-creation patterns, and key same-account resource policy nuances."
---

## Official Documentation References
* [AWS IAM User Guide: Permissions boundaries for IAM entities](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
* [AWS IAM User Guide: Session policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session)
* [AWS IAM Policy Reference: Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS Organizations User Guide: Service Control Policies (SCPs) & Resource Control Policies (RCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies.html)
* Companion Guide: [AWS IAM Policy Architecture: Identity vs. Resource Policies](/aws/iam/aws-policy/)

---

## 1. Guardrails & Policy Evaluation Order at a Glance

Before diving into the CLI lab, it helps to separate **policies that grant access** from **guardrail policies that only set a maximum ceiling** (intersection filters):

| Guardrail Type | Attached To | Grants Permissions? | Primary Purpose | Requires AWS Organizations? |
| :--- | :--- | :--- | :--- | :--- |
| **Service Control Policy (SCP)** | Org Root, OU, or Member Account | **No** | Caps what **principals** in member accounts can call | Yes (Management / Delegated Admin) |
| **Resource Control Policy (RCP)** | Org Root, OU, or Member Account | **No** | Caps **who** can access member-account resources (S3, KMS, STS, Secrets Manager, SQS, ECR, DynamoDB) | Yes (Management / Delegated Admin) |
| **Permissions Boundary** | IAM User or IAM Role | **No** | Caps the maximum identity permissions of a specific entity | **No** (Single-account IAM) |
| **Session Policy (`--policy`)** | Single `sts:AssumeRole` / federation session | **No** | Down-scopes one temporary STS credential session at runtime | **No** (Single-account STS) |

For a standard same-account identity call, AWS resolves permissions using this decision flow:

```text
Incoming Request
   │
   ├─► Any Explicit DENY (any policy layer)? ──► YES ──► DENY
   │
   ├─► Allowed by Org Guardrails (SCP & RCP)? ─► NO  ──► DENY (Implicit)
   │
   ├─► Allowed by Permissions Boundary? ───────► NO  ──► DENY (Implicit)
   │
   ├─► Allowed by Session Policy (if passed)? ─► NO  ──► DENY (Implicit)
   │
   └─► Allowed by Identity Policy (or Resource Policy)? ─► YES ─► ALLOW
```

In short, an **identity-based call** only succeeds in the intersection:

```text
Effective Identity Permissions = Identity Policy ∩ Permissions Boundary ∩ Session Policy ∩ SCP
```

---

## 2. Lab Setup (`$0` Cost, Single AWS Account)

This lab uses one IAM policy and one IAM role in a clean AWS account (`111122223333`). Using `AdministratorAccess` as the identity policy makes the cap crystal clear: if *anything* gets blocked, it proves the guardrail stopped it.

### Environment Prep
```bash
export AWS_PROFILE=your-admin-profile
export AWS_REGION=ap-southeast-2
export ACC_ID=111122223333
```

### UI Walkthrough (Console Equivalent)
1. **Create the boundary policy:** Open **IAM Console → Policies → Create policy → JSON**, create `S3ReadOnlyBoundary` allowing `s3:ListAllMyBuckets`, `s3:ListBucket`, `s3:GetObject`, and `sts:GetCallerIdentity`.
2. **Create the bounded role:** Open **IAM Console → Roles → Create role → Custom trust policy**, trust `arn:aws:iam::111122223333:root`.
3. Attach **`AdministratorAccess`**.
4. Expand **Set permissions boundary → Use a permissions boundary to control the maximum role permissions**, select **`S3ReadOnlyBoundary`**, and name the role **`pb-capped-admin-role`**.

### CLI Setup
```bash
cat <<'EOF' > /tmp/s3-boundary.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:ListBucket",
        "s3:GetObject",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
EOF

cat <<EOF > /tmp/trust-self.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::${ACC_ID}:root" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

aws iam create-policy \
  --policy-name S3ReadOnlyBoundary \
  --policy-document file:///tmp/s3-boundary.json

aws iam create-role \
  --role-name pb-capped-admin-role \
  --assume-role-policy-document file:///tmp/trust-self.json \
  --permissions-boundary "arn:aws:iam::${ACC_ID}:policy/S3ReadOnlyBoundary"

aws iam attach-role-policy \
  --role-name pb-capped-admin-role \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

sleep 10
```

Verified creation output confirms the role carries `S3ReadOnlyBoundary` alongside `AdministratorAccess`:

```json
{
    "Role": {
        "RoleName": "pb-capped-admin-role",
        "Arn": "arn:aws:iam::111122223333:role/pb-capped-admin-role",
        "PermissionsBoundary": {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/S3ReadOnlyBoundary"
        }
    }
}
```

---

## 3. Test 1: Proving a Permissions Boundary Caps `AdministratorAccess`

Run `aws sts assume-role` inside a **subshell `( ... )`** so temporary credential exports do not overwrite your outer terminal profile (`unset AWS_PROFILE` ensures the exported `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` are used directly):

```bash
(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
    --role-session-name boundary-test \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== 1. Allowed by BOTH Admin + Boundary (should SUCCEED) ==="
  aws s3 ls

  echo "=== 2. Allowed by Admin, BLOCKED by Boundary (should FAIL AccessDenied) ==="
  aws ec2 describe-vpcs --region ap-southeast-2 || true
)
```

**Observed Output:**
```text
=== 1. Allowed by BOTH Admin + Boundary (should SUCCEED) ===
=== 2. Allowed by Admin, BLOCKED by Boundary (should FAIL AccessDenied) ===

aws: [ERROR]: An error occurred (UnauthorizedOperation) when calling the DescribeVpcs operation: You are not authorized to perform this operation. User: arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/boundary-test is not authorized to perform: ec2:DescribeVpcs because no permissions boundary allows the ec2:DescribeVpcs action
```

Even with **`AdministratorAccess`** attached, AWS explicitly names the missing boundary permission:
> `because no permissions boundary allows the ec2:DescribeVpcs action`

---

## 4. Test 2: Adding an STS Session Policy (`--policy`)

Next, assume the exact same role while passing an inline **Session Policy** (`--policy`) that permits **only** `sts:GetCallerIdentity`:

```bash
(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
    --role-session-name session-policy-test \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}' \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== Allowed by Identity + Boundary + SessionPolicy (SUCCEEDS) ==="
  aws sts get-caller-identity

  echo "=== Allowed by Identity + Boundary, BLOCKED by SessionPolicy (FAILS) ==="
  aws s3 ls || true
)
```

**Observed Output:**
```text
=== Allowed by Identity + Boundary + SessionPolicy (SUCCEEDS) ===
{
    "UserId": "AROAYIJMFZZ4IH4VXMLWZ:session-policy-test",
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/session-policy-test"
}
=== Allowed by Identity + Boundary, BLOCKED by SessionPolicy (FAILS) ===

aws: [ERROR]: An error occurred (AccessDenied) when calling the ListBuckets operation: User: arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/session-policy-test is not authorized to perform: s3:ListAllMyBuckets because no session policy allows the s3:ListAllMyBuckets action
```

### What `--policy` Does (and Does Not Do)
1. **For normal API calls, this session can ONLY run `aws sts get-caller-identity`.** Every other service call fails — even though `AdministratorAccess` and `S3ReadOnlyBoundary` both allow S3.
2. **A session policy cannot elevate privileges.** `sts:GetCallerIdentity` works only because it is allowed by **all three** layers (`AdministratorAccess` ∩ `S3ReadOnlyBoundary` ∩ `--policy`). Passing `"Action": "ec2:DescribeVpcs"` in `--policy` would still be rejected by `S3ReadOnlyBoundary`.

> **Real-world use case:** Teams share one reusable IAM role across CI/CD runners or worker microservices and pass `--policy` during `AssumeRole` to restrict each temporary run to a single S3 prefix, DynamoDB table, or API action without creating dozens of separate roles.

### Can You Create a Session Policy in the AWS Console UI?

**No — there is no standalone "Session Policy" object or "Switch Role + Session Policy" field in the AWS Console UI.**

Unlike a **Permissions Boundary** (which is a regular managed policy you create in **IAM → Policies** and attach to a role), a **Session Policy only exists at runtime** when software calls an AWS STS API (`AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`, or `GetFederationToken`):
* The AWS Console **Switch Role** form (`Account`, `Role`, `Display Name`) has **no box** to pass `--policy` or `--policy-arns` — console role switching always uses the target role's full attached permissions (capped by its Permissions Boundary and SCPs).

**What you CAN do in the AWS Console UI:**
1. **Create a reusable Managed Policy for `--policy-arns`:**
   * Open **IAM Console → Policies → Create policy → JSON** and save a normal Customer Managed Policy (for example, `OnlyGetCallerIdentityPolicy`).
   * At runtime, pass up to **10** managed policy ARNs instead of typing inline JSON:
     ```bash
     aws sts assume-role \
       --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
       --role-session-name managed-session-policy-test \
       --policy-arns "arn=arn:aws:iam::${ACC_ID}:policy/OnlyGetCallerIdentityPolicy"
     ```
2. **Run it inside the browser via AWS CloudShell:** Click the **CloudShell (`>_`)** icon in the top AWS Console bar and run the `aws sts assume-role --policy ...` commands directly from the Console UI.
3. **Preview Identity + Boundary in IAM Policy Simulator:** Open **IAM Console → Tools → Policy Simulator** (`https://policysim.aws.amazon.com/`) to test Identity Policies vs. Permissions Boundaries visually (runtime `--policy` session down-scoping still happens in STS CLI/SDK calls).

---

## 5. Production Patterns & Key Exam Nuances

### Pattern 1: Delegated Role Creation Without Privilege Escalation
In enterprise AWS accounts, platform teams let developers create their own application roles (`iam:CreateRole`, `iam:AttachRolePolicy`) **only if** the new role carries a mandatory permissions boundary:

```json
{
  "Sid": "AllowCreateAppRoleOnlyWithBoundary",
  "Effect": "Allow",
  "Action": [
    "iam:CreateRole",
    "iam:AttachRolePolicy",
    "iam:PutRolePermissionsBoundary"
  ],
  "Resource": "arn:aws:iam::111122223333:role/app-*",
  "Condition": {
    "StringEquals": {
      "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/S3ReadOnlyBoundary"
    }
  }
}
```

Pair this with an explicit `Deny` preventing developers from calling `iam:DeleteRolePermissionsBoundary` or modifying the boundary policy itself — otherwise they could create an `app-*` role, attach `AdministratorAccess`, delete its boundary, and escalate to full admin.

#### Hands-On Verification: Delegated Role Creation Lab
Create `DelegatedRoleCreatorPolicy` and attach it to `pb-delegated-creator`:

```bash
cat <<EOF > /tmp/delegated-creator.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCreateAppRoleOnlyWithBoundary",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:PutRolePermissionsBoundary"
      ],
      "Resource": "arn:aws:iam::${ACC_ID}:role/app-*",
      "Condition": {
        "StringEquals": {
          "iam:PermissionsBoundary": "arn:aws:iam::${ACC_ID}:policy/S3ReadOnlyBoundary"
        }
      }
    },
    {
      "Sid": "DenyWeakeningBoundary",
      "Effect": "Deny",
      "Action": [
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeletePolicy",
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion"
      ],
      "Resource": [
        "arn:aws:iam::${ACC_ID}:role/app-*",
        "arn:aws:iam::${ACC_ID}:policy/S3ReadOnlyBoundary"
      ]
    }
  ]
}
EOF

aws iam create-policy \
  --policy-name DelegatedRoleCreatorPolicy \
  --policy-document file:///tmp/delegated-creator.json

aws iam create-role \
  --role-name pb-delegated-creator \
  --assume-role-policy-document file:///tmp/trust-self.json

aws iam attach-role-policy \
  --role-name pb-delegated-creator \
  --policy-arn "arn:aws:iam::${ACC_ID}:policy/DelegatedRoleCreatorPolicy"

sleep 10
```

Now assume `pb-delegated-creator` and test three actions — creating an unbounded role (blocked), creating a bounded role and attaching `AdministratorAccess` (allowed, yet still capped), and trying to strip the boundary (explicitly denied):

```bash
(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-delegated-creator" \
    --role-session-name dev-ci \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== Attack 1: Create role WITHOUT boundary (must FAIL AccessDenied) ==="
  aws iam create-role \
    --role-name app-evil-admin \
    --assume-role-policy-document file:///tmp/trust-self.json || true

  echo "=== Compliant: Create role WITH S3ReadOnlyBoundary (must SUCCEED) ==="
  aws iam create-role \
    --role-name app-ok-worker \
    --assume-role-policy-document file:///tmp/trust-self.json \
    --permissions-boundary "arn:aws:iam::${ACC_ID}:policy/S3ReadOnlyBoundary"

  echo "=== Attack 2: Attach AdministratorAccess to app-ok-worker (SUCCEEDS, still capped) ==="
  aws iam attach-role-policy \
    --role-name app-ok-worker \
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

  echo "=== Attack 3: Try removing boundary from app-ok-worker (must FAIL Explicit Deny) ==="
  aws iam delete-role-permissions-boundary --role-name app-ok-worker || true
)

sleep 10
```

**Observed Output:**
```text
=== Attack 1: Create role WITHOUT boundary (must FAIL AccessDenied) ===

aws: [ERROR]: An error occurred (AccessDenied) when calling the CreateRole operation: User: arn:aws:sts::111122223333:assumed-role/pb-delegated-creator/dev-ci is not authorized to perform: iam:CreateRole on resource: arn:aws:iam::111122223333:role/app-evil-admin because no identity-based policy allows the iam:CreateRole action.
=== Compliant: Create role WITH S3ReadOnlyBoundary (must SUCCEED) ===
{
    "Role": {
        "RoleName": "app-ok-worker",
        "Arn": "arn:aws:iam::111122223333:role/app-ok-worker",
        "PermissionsBoundary": {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/S3ReadOnlyBoundary"
        }
    }
}
=== Attack 3: Try removing boundary from app-ok-worker (must FAIL Explicit Deny) ===

aws: [ERROR]: An error occurred (AccessDenied) when calling the DeleteRolePermissionsBoundary operation: User: arn:aws:sts::111122223333:assumed-role/pb-delegated-creator/dev-ci is not authorized to perform: iam:DeleteRolePermissionsBoundary on resource: role app-ok-worker with an explicit deny in an identity-based policy: arn:aws:iam::111122223333:policy/DelegatedRoleCreatorPolicy.
```

Finally, assume `app-ok-worker` to confirm that even after `AdministratorAccess` was attached, it still cannot call EC2:

```bash
(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/app-ok-worker" \
    --role-session-name worker-check \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== app-ok-worker S3 check (SUCCEEDS) ==="
  aws s3 ls

  echo "=== app-ok-worker EC2 check (must FAIL despite AdministratorAccess) ==="
  aws ec2 describe-vpcs --region ap-southeast-2 || true
)
```

**Observed Output:**
```text
=== app-ok-worker S3 check (SUCCEEDS) ===
=== app-ok-worker EC2 check (must FAIL despite AdministratorAccess) ===

aws: [ERROR]: An error occurred (UnauthorizedOperation) when calling the DescribeVpcs operation: You are not authorized to perform this operation. User: arn:aws:sts::111122223333:assumed-role/app-ok-worker/worker-check is not authorized to perform: ec2:DescribeVpcs because no permissions boundary allows the ec2:DescribeVpcs action
```

### Nuance 2: Same-Account Resource Policy Exception
Permissions Boundaries and Session Policies cap **identity-based permissions**, not standalone grants from a same-account **resource-based policy**. Depending on which `"Principal"` ARN is named on a same-account S3 bucket policy allowing `s3:PutObject` (while `S3ReadOnlyBoundary` omits `s3:PutObject`), AWS behaves differently:

| Bucket Policy `"Principal"` (Same Account) | Can it upload (`s3:PutObject`)? | Why? |
| :--- | :--- | :--- |
| **`arn:aws:iam::111122223333:role/pb-capped-admin-role`** *(Role ARN)* | **NO — Blocked (`AccessDenied`)** | For a Role ARN grant in the same account, AWS still enforces the role's **Permissions Boundary**. |
| **`arn:aws:iam::111122223333:user/alice`** *(IAM User ARN)* | **YES — Succeeds (Bypasses boundary)** | Direct same-account resource grants to an IAM User ARN bypass implicit denies in the boundary (unless the boundary has an Explicit `Deny`). |
| **`arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/boundary-bypass-test`** *(Exact Session ARN)* | **YES — Succeeds (Bypasses boundary & `--policy`)** | Direct same-account resource grants to the exact live Session ARN bypass implicit denies in both the **Permissions Boundary** and `--policy` **Session Policy**. |

> Organization **SCPs** and **RCPs**, by contrast, still enforce hard guardrails across the entire account and cannot be bypassed this way.

#### Hands-On Verification: Role ARN vs. Session ARN Bucket Policy Lab

Create a temporary test bucket:
```bash
export BUCKET="pb-eval-lab-${ACC_ID}-$(date +%s)"
echo "hello iam" > /tmp/hello.txt
aws s3 mb "s3://${BUCKET}" --region ap-southeast-2
```

**Test A — Bucket policy grants `s3:PutObject` to the Role ARN (still blocked):**
```bash
cat <<EOF > /tmp/bp-role.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy --bucket "${BUCKET}" --policy file:///tmp/bp-role.json
sleep 3

(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
    --role-session-name boundary-bypass-test \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== Test A: Bucket policy -> Role ARN (must FAIL AccessDenied) ==="
  aws s3 cp /tmp/hello.txt "s3://${BUCKET}/role-arn.txt" || true
)
```

**Observed Output:**
```text
=== Test A: Bucket policy -> Role ARN (must FAIL AccessDenied) ===
upload failed: /tmp/hello.txt to s3://pb-eval-lab-111122223333-1796305279/role-arn.txt An error occurred (AccessDenied) when calling the PutObject operation: User: arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/boundary-bypass-test is not authorized to perform: s3:PutObject on resource: "arn:aws:s3:::pb-eval-lab-111122223333-1796305279/role-arn.txt" because no permissions boundary allows the s3:PutObject action
```

**Test B — Bucket policy grants `s3:PutObject` to the exact Session ARN (bypasses boundary):**
```bash
cat <<EOF > /tmp/bp-session.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:sts::${ACC_ID}:assumed-role/pb-capped-admin-role/boundary-bypass-test" },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy --bucket "${BUCKET}" --policy file:///tmp/bp-session.json
sleep 3

(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
    --role-session-name boundary-bypass-test \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== Test B: Bucket policy -> Exact Session ARN (SUCCEEDS, bypasses boundary) ==="
  aws s3 cp /tmp/hello.txt "s3://${BUCKET}/session-arn.txt"
)
```

**Observed Output:**
```text
=== Test B: Bucket policy -> Exact Session ARN (SUCCEEDS, bypasses boundary) ===
upload: /tmp/hello.txt to s3://pb-eval-lab-111122223333-1796305279/session-arn.txt
```

**Test C — Exact Session ARN + `--policy` Session Policy (bypasses both Boundary and `--policy`):**
```bash
(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/pb-capped-admin-role" \
    --role-session-name boundary-bypass-test \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}' \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')
  unset AWS_PROFILE

  echo "=== Test C1: aws s3 ls blocked by Session Policy (must FAIL AccessDenied) ==="
  aws s3 ls || true

  echo "=== Test C2: s3 cp still SUCCEEDS via direct Session ARN bucket grant ==="
  aws s3 cp /tmp/hello.txt "s3://${BUCKET}/session-policy-bypass.txt"
)
```

**Observed Output:**
```text
=== Test C1: aws s3 ls blocked by Session Policy (must FAIL AccessDenied) ===

aws: [ERROR]: An error occurred (AccessDenied) when calling the ListBuckets operation: User: arn:aws:sts::111122223333:assumed-role/pb-capped-admin-role/boundary-bypass-test is not authorized to perform: s3:ListAllMyBuckets because no session policy allows the s3:ListAllMyBuckets action
=== Test C2: s3 cp still SUCCEEDS via direct Session ARN bucket grant ===
upload: /tmp/hello.txt to s3://pb-eval-lab-111122223333-1796305279/session-policy-bypass.txt
```

---

## 6. Cleanup

Remove the temporary S3 bucket, all lab roles, policies, and `/tmp` JSON files when finished:

```bash
aws s3 rb "s3://${BUCKET}" --force

aws iam detach-role-policy \
  --role-name pb-capped-admin-role \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name pb-capped-admin-role

aws iam detach-role-policy \
  --role-name app-ok-worker \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name app-ok-worker

aws iam detach-role-policy \
  --role-name pb-delegated-creator \
  --policy-arn "arn:aws:iam::${ACC_ID}:policy/DelegatedRoleCreatorPolicy"
aws iam delete-role --role-name pb-delegated-creator

aws iam delete-policy \
  --policy-arn "arn:aws:iam::${ACC_ID}:policy/S3ReadOnlyBoundary"
aws iam delete-policy \
  --policy-arn "arn:aws:iam::${ACC_ID}:policy/DelegatedRoleCreatorPolicy"

rm -f /tmp/s3-boundary.json /tmp/trust-self.json /tmp/delegated-creator.json /tmp/bp-role.json /tmp/bp-session.json /tmp/hello.txt
```

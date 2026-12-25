---
title: "AWS IAM EP03 | Permissions Policy vs. Resource Policy, the Principal Binary Rule, Explicit Deny & Session Revocation"
date: 2026-12-25T12:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "S3", "Resource Policy", "Permissions Policy", "Explicit Deny", "Session Revocation", "Cloud Security", "Architecture"]
aliases: ["/aws/iam/aws-policy/", "/posts/aws-policy/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Episode 3 of the AWS IAM series: merging the universal Principal binary rule across all six AWS policy types with Identity-based (Permissions) vs. Resource-based policy evaluation, Explicit Deny, emergency session revocation, hands-on S3 collision labs, and 5-second AccessDenied debugging with IAM Access Troubleshooter."
---

## Official Documentation & Series Links
* **Previous Episodes:**
  * [AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/)
  * [AWS IAM EP02 | AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, MFA Hardening, and Session Revocation](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/)
* [AWS IAM User Guide: Identity-based policies and resource-based policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_identity-vs-resource.html)
* [AWS IAM Policy Reference: JSON Policy Elements: Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS IAM User Guide: Cross-Account Resource Access](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_cross-account.html)
* [AWS IAM User Guide: Revoking IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)

---

## 1. The Opening Hook: Why Removing a User Isn't Enough

In [EP02](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/), we built a clean three-layer IAM architecture: `AppBackendRole` with a `:root` Trust Policy, a `BackendTeam` IAM Group holding the `sts:AssumeRole` permission, and S3 permissions attached to the role.

Now imagine `dev-test` leaves the company today. You follow the textbook offboarding step and remove `dev-test` from the `BackendTeam` group. Problem solved?

**Not immediately.**

Removing a user from a group—or even deleting the IAM user—only blocks them from requesting **new** temporary credentials. If `dev-test` already assumed `AppBackendRole` ten minutes ago, their temporary `ASIA...` keys remain valid until they expire (1 hour by default, up to 12 hours).

In real production environments, teams handle offboarding in two tiers:
1. **95% of normal offboarding (Cut the source + wait):** Remove the user from IAM Groups and deactivate their access keys / console password (or suspend them in IAM Identity Center / Okta). Let existing short-lived `ASIA...` sessions expire naturally, keep the disabled account for a 30–90 day observation window, then delete it.
2. **5% of emergency incidents (Compromised keys / abrupt termination):** Run **Revoke active sessions** on the role.

Under the hood, **Revoke active sessions** attaches a single inline policy (`AWSRevokeOlderSessions`) to the role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSRevokeOlderSessions",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {
          "aws:TokenIssueTime": "2026-12-25T12:00:00Z"
        }
      }
    }
  ]
}
```

The moment this policy lands, `dev-test`'s old `ASIA...` token hits `AccessDenied`—even though `AppBackendRole` still has `AmazonS3ReadOnlyAccess` attached. Meanwhile, active teammates still in `BackendTeam` simply re-run `sts:AssumeRole` to get a fresh token stamped after the cutoff time and keep working.

That raises the core question for Episode 03: **How are AWS IAM policies structured, and how does AWS decide who wins when multiple policies collide—especially between Identity-based (Permissions) Policies and Resource-based Policies?**

---

## 2. The Core Mental Model: The Universal Binary Rule

AWS IAM policy terminology can feel overwhelming at first: *Bucket Policies, Trust Policies, Managed Policies, Inline Policies, Permissions Boundaries, Session Policies, and Service Control Policies (SCPs)*.

Beneath the labels, every single AWS IAM JSON policy obeys one strict structural rule:

> **The Universal Binary Rule:**  
> A policy statement either **MUST have a `"Principal"`** (because it is attached to a resource or a role's front door), or it **must NOT have a `"Principal"`** (because it attaches to an identity, session, or org guardrail).

```text
                               AWS IAM JSON POLICIES
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
     RESOURCE-SIDE ARCHETYPE                         IDENTITY-SIDE ARCHETYPE
    [ MUST have "Principal" ]                       [ NO "Principal" allowed ]
                 │                                               │
   Attached to the RESOURCE / DOOR                 Attached to the CALLER / IDENTITY
   Answers: "WHO is allowed in?"                   Answers: "WHAT can this caller do?"
                 │                                               │
   ├── IAM Role Trust Policy                       ├── Permissions Policy (Managed/Inline)
   └── Resource Policy (S3, KMS, SQS, etc.)        ├── Session Policy (STS AssumeRole)
                                                   ├── Permissions Boundary
                                                   └── Service Control Policy (SCP)
```

* **Resource-side (`"Principal"` is mandatory):** When a policy sits directly on a resource (an S3 bucket, an SQS queue, or the "front door" of an IAM Role), AWS does not know who is knocking—you must explicitly specify who is allowed or denied.
* **Identity-side (`"Principal"` is forbidden):** When a policy attaches to an IAM user, group, or role, the caller's identity is already established by context. Including `"Principal"` triggers a `MalformedPolicyDocument` validation error.

> **Aha! Moment from EP01 & EP02:**  
> An IAM Role's **Trust Policy** (`AssumeRolePolicyDocument`) is actually a **Resource-based Policy** attached to the role itself. That is why it has a `"Principal"` block—the role is the resource being protected, and `sts:AssumeRole` is the action.

### 2.1 Structural Policy Matrix (All 6 AWS Policy Types)

| Structural Group | Policy Name | Where It Attaches | What It Does |
| :--- | :--- | :--- | :--- |
| **Must Have `"Principal"`**<br>*(Resource-based)* | **Trust Policy** | An IAM Role (`AssumeRolePolicyDocument`) | Controls **who** can call `sts:AssumeRole` (or federated STS APIs) to assume that role. |
| **Must Have `"Principal"`**<br>*(Resource-based)* | **Resource Policy** | S3 Bucket, KMS Key, SQS Queue, SNS Topic, Secrets Manager, Lambda, etc. | Controls **who** can interact with that specific resource directly *(always inline, never managed)*. |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Permissions Policy** | An IAM User, IAM Group, or IAM Role | Grants **what** actions that identity is permitted to perform *(AWS Managed, Customer Managed, or Inline)*. |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Session Policy** | Passed dynamically via `aws sts assume-role --policy` | Temporarily down-scopes a role's permissions for a single STS session *(intersection filter)*. |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Permissions Boundary** | An IAM User or IAM Role | Sets the **maximum permission ceiling** that the identity can never exceed. |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Service Control Policy (SCP)** | An AWS Organization Root, OU, or Account | Sets hard, account-wide guardrails for all IAM users and roles across an AWS account. |

### 2.2 Field-by-Field Cheat Sheet & the `"Resource"` Nuance

When authoring JSON policies quickly, remember the exact required elements for the three everyday policy types:

| Policy Type | Attached To | Required Fields (besides `"Effect"`) | Think of It As... |
| :--- | :--- | :--- | :--- |
| **1. Trust Policy** *(special resource policy)* | **IAM Role only** | `"Principal"` + `"Action"` *(**NO `"Resource"`** — the role itself is implicitly the resource)* | *"Who can enter this Role?"* |
| **2. Permissions Policy** *(identity-based)* | **User, Group, or Role** | `"Action"` + `"Resource"` *(**NO `"Principal"`** — the attached identity is implicitly the caller)* | *"What can this identity do?"* |
| **3. Resource-Based Policy** *(S3, SQS, KMS, SNS, Lambda, etc.)* | **The AWS Resource itself** | `"Principal"` + `"Action"` + `"Resource"` | *"Who can touch this resource?"* |

> **Key Edge Cases to Remember:**
> 1. **Optional `"Condition"`:** All three policy types accept a `"Condition"` block (e.g., require MFA, restrict by `aws:SourceIp`, check `aws:PrincipalOrgID`, or revoke via `aws:TokenIssueTime`).
> 2. **`"Resource"` Differences:**
>    * **Trust Policy:** AWS **forbids** `"Resource"` in the JSON—omit it completely.
>    * **S3 Bucket Policy:** Bucket-level actions (`s3:ListBucket`) target the bucket ARN (`arn:aws:s3:::bucket-name`), whereas object-level actions (`s3:GetObject`) target the object ARN (`arn:aws:s3:::bucket-name/*`).
>    * **KMS Key Policy / SQS / SNS:** Still requires `"Resource"`—often `"*"` for KMS (meaning *"this KMS key itself"*), or the queue/topic ARN for SQS/SNS.

---

## 3. Identity-Based vs. Resource-Based Policies in Detail

Most day-to-day access control comes down to two policy families sitting on opposite sides of an API request:

```text
+----------------------------------+         +----------------------------------+
|    IDENTITY-BASED POLICY         |         |     RESOURCE-BASED POLICY        |
|    (Permissions Policy)          |         |     (S3 Bucket / Trust Policy)   |
|                                  |         |                                  |
| Attached to: User, Group, Role   | ------> | Attached to: S3, Role, KMS, SQS  |
| Answers: "What can I do?"        | Request | Answers: "Who can touch me?"     |
| Has Principal field? NO          |         | Has Principal field? YES         |
+----------------------------------+         +----------------------------------+
```

| Feature | Identity-Based (Permissions) Policy | Resource-Based Policy |
| :--- | :--- | :--- |
| **Attached to** | IAM Users, Groups, or Roles | AWS Resources (S3 Buckets, IAM Roles, KMS Keys, SQS Queues, SNS Topics, Lambda Functions) |
| **Core question** | *"What actions can this identity perform on which resources?"* | *"Which principals are allowed to access this resource?"* |
| **`Principal` element** | **Not allowed** (the attached identity *is* the principal) | **Required** (must explicitly specify who is allowed or denied) |
| **Inline vs. Managed** | Supports AWS Managed, Customer Managed, and Inline policies | Always **inline** on the resource itself |
| **Cross-account access** | Alone, cannot grant access to another account's resource | Can grant direct cross-account access (no `AssumeRole` needed for supported services like S3/SQS) |

### 3.1 Resource-Side Nuances: Deleted Role ARNs & Resource-Wide `Deny` Guardrails

1. **The Deleted Role ARN Trap (Trust & Bucket Policies):**  
   When you save a Trust Policy or Bucket Policy referencing a specific IAM Role ARN in `"Principal"`, AWS internally converts that ARN into the role's immutable Unique Principal ID (e.g., `AROA...`). If you delete and recreate the role with the exact same name, the new role gets a new `AROA...` ID and access **breaks** until you re-save the policy.

2. **Resource-Wide `Deny` Guardrails (e.g., Enforce HTTPS Only):**  
   A single `Deny` statement on an S3 bucket protects it from **every** caller—even administrators—regardless of how many IAM roles exist in the account:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceTLSRequestsOnly",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::example-bucket-name",
        "arn:aws:s3:::example-bucket-name/*"
      ],
      "Condition": {
        "Bool": {
          "aws:SecureTransport": "false"
        }
      }
    }
  ]
}
```

### 3.2 Identity-Side Nuances: Managed vs. Inline, Session Policies, Boundaries & SCPs

#### Managed vs. Inline Permissions Policies
Neither flavor allows a `"Principal"` key, but their lifecycle and operational models differ sharply:

```text
                           PERMISSIONS POLICIES
                                    │
           ┌────────────────────────┴────────────────────────┐
           ▼                                                 ▼
    MANAGED POLICIES                                  INLINE POLICIES
 • Standalone first-class IAM object               • Embedded directly in identity
 • Possesses unique ARN                            • No independent ARN / lifecycle
 • Reusable across hundreds of roles/users         • 1-to-1 tight coupling
 • Supports version control & instant rollbacks    • Deleted automatically with entity
 • Attached via: `attach-role-policy`              • Injected via: `put-role-policy`
```

#### Session Policies, Permissions Boundaries & SCPs
* **Session Policy:** Passed dynamically at runtime via `sts:AssumeRole --policy` to down-scope a single session via intersection:
  $$\text{Effective Permissions} = \text{Identity Permissions} \cap \text{Session Policy}$$
  ```bash
  aws sts assume-role \
    --role-arn "arn:aws:iam::123456789012:role/AppBackendRole" \
    --role-session-name "batch-readonly-job" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket-name/*"}]}'
  ```
* **Permissions Boundary:** Attached to an IAM user or role to cap the maximum permissions that identity can ever hold (even if a broader permissions policy is attached).
* **Service Control Policy (SCP):** Attached at the AWS Organizations Root, OU, or Account level. SCPs never grant permissions; they cap the maximum effective permissions for all IAM entities in an account.

---

## 4. Policy Evaluation Logic: Explicit Deny, Single-Account OR & Cross-Account AND

When an IAM Role calls an AWS resource (such as an S3 bucket), AWS evaluates **all** applicable policies through this exact decision flow:

```text
                     [ Incoming API Request ]
                                │
                                ▼
                   ┌───────────────────────────┐
                   │  Is there an EXPLICIT     │── YES ──► [ REJECT / EXPLICIT DENY ]
                   │  DENY in ANY policy?      │
                   └───────────────────────────┘
                                │ NO
                                ▼
                   ┌───────────────────────────┐
                   │ Allowed by SCP, RCP &     │── NO ───► [ REJECT / IMPLICIT DENY ]
                   │ Permissions Boundary?     │
                   └───────────────────────────┘
                                │ YES
                                ▼
                   ┌───────────────────────────┐
                   │    Is this Cross-Account? │
                   └───────────────────────────┘
                     │                       │
               YES   │                       │  NO (Single Account)
                     ▼                       ▼
       ┌────────────────────────┐  ┌────────────────────────┐
       │ Requires ALLOW in:     │  │ Requires ALLOW in:     │
       │ 1. Caller Identity Pol │  │ 1. Caller Identity Pol │
       │          AND           │  │           OR           │
       │ 2. Resource Policy     │  │ 2. Resource Policy     │
       └────────────────────────┘  └────────────────────────┘
                     │                       │
                     ▼                       ▼
            [ ALLOW REQUEST ]       [ ALLOW REQUEST ]
```

Memorize these four core rules:

1. **Default Deny (Implicit Deny):** Every request starts as denied by default.
2. **Explicit Deny ALWAYS Wins:** If **any** applicable policy (Identity-based, Resource-based, SCP, RCP, or Session Policy) contains a matching `"Effect": "Deny"`, the request is rejected immediately—no `Allow` anywhere (not even `AdministratorAccess`) can override it.
3. **Same-Account Access = Union (OR Logic):** For standard resources like S3 inside the **same AWS account** (assuming no Explicit Deny or org guardrail), an `Allow` in **either** the Identity Policy **or** the Resource Policy grants access.
   * *Note:* As shown in [EP02](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/), an IAM Role Trust Policy using `:root` is a delegation exception—it delegates authority to the account's IAM policies, so the caller's Identity Policy must also allow `sts:AssumeRole`.
4. **Cross-Account Access = Intersection (AND Logic):** When Account A's role accesses Account B's S3 bucket, **both** Account A's Identity Policy **and** Account B's Bucket Policy must allow the request (excluding public/anonymous bucket policies).

| Scenario | Identity Policy (on Role) | Resource Policy (on S3 Bucket) | Final Result | Why? |
| :--- | :--- | :--- | :--- | :--- |
| **1. Standard setup** | `Allow s3:GetObject` | *(None)* | **ALLOW** | Same-account union (Identity allows) |
| **2. Resource-only grant** | *(Zero S3 permissions)* | `Allow` this Role | **ALLOW** | Same-account union (Resource allows) |
| **3. Explicit Deny collision** | `Allow s3:*` | `Deny` this Role | **EXPLICIT DENY** | Explicit Deny overrides every Allow |
| **4. Cross-account (missing one side)** | `Allow s3:GetObject` | *(No Allow for Account A)* | **IMPLICIT DENY** | Cross-account requires BOTH sides |

---

## 5. Hands-On Labs: Seeing Policies Collide (CLI)

> **Prerequisites:** These labs continue from [EP02](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/) using `dev-test`, `BackendTeam`, `AppBackendRole`, a `backend-role` CLI profile (auto-assuming `AppBackendRole`), and an admin profile (`admin`) in account `123456789012`. Replace `123456789012` and the S3 bucket name with your own values.

### Lab 1: Emergency Session Revocation (`Explicit Deny` in Action)

**Step 1.1 — Assume `AppBackendRole` as `dev-test` and export the temporary keys:**

```bash
# Run in Terminal A (dev-test)
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name dev-test-session \
  --profile dev-test
```

Export the returned `ASIA...` credentials in Terminal A and confirm S3 access works:

```bash
export AWS_ACCESS_KEY_ID="<PASTE_ASIA_KEY>"
export AWS_SECRET_ACCESS_KEY="<PASTE_SECRET_KEY>"
export AWS_SESSION_TOKEN="<PASTE_SESSION_TOKEN>"

aws s3 ls
# Output: Lists buckets normally
```

**Step 1.2 — Remove `dev-test` from `BackendTeam` and test again:**

```bash
# Run in Terminal B (admin)
aws iam remove-user-from-group \
  --group-name BackendTeam \
  --user-name dev-test \
  --profile admin
```

Back in **Terminal A**, run `aws s3 ls` again:

```bash
aws s3 ls
# Still succeeds! Removing the user from the group did NOT kill the active ASIA... token.
```

**Step 1.3 — Revoke active sessions using `aws:TokenIssueTime`:**

```bash
# Run in Terminal B (admin) — ensure your system clock is synced to UTC
CUTOFF_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

cat <<EOF > revoke-older-sessions.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSRevokeOlderSessions",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {
          "aws:TokenIssueTime": "${CUTOFF_TIME}"
        }
      }
    }
  ]
}
EOF

aws iam put-role-policy \
  --role-name AppBackendRole \
  --policy-name AWSRevokeOlderSessions \
  --policy-document file://revoke-older-sessions.json \
  --profile admin
```

Wait ~10 seconds for IAM propagation, then re-test in **Terminal A**:

```bash
aws s3 ls
# Output: An error occurred (AccessDenied) when calling the ListBuckets operation: ... with an explicit deny in an identity-based policy
```

Clean up the revoke policy and clear Terminal A's temporary variables before Lab 2:

```bash
# Terminal B (admin)
aws iam delete-role-policy \
  --role-name AppBackendRole \
  --policy-name AWSRevokeOlderSessions \
  --profile admin

# Terminal A
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
```

---

### Lab 2: Identity Policy vs. S3 Resource Policy Head-to-Head

Create a test S3 bucket and upload a sample file:

```bash
BUCKET="ep03-policy-lab-123456789012"

aws s3 mb "s3://${BUCKET}" --region us-east-1 --profile admin
echo "secret-config=true" > secret.txt
aws s3 cp secret.txt "s3://${BUCKET}/secret.txt" --profile admin
```

#### Scenario A: Zero Identity Permissions + Resource Policy `Allow` → **ALLOW**

First, detach `AmazonS3ReadOnlyAccess` from `AppBackendRole` so the role has **zero** identity permissions:

```bash
aws iam detach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess \
  --profile admin
```

Now attach a **Resource-based Policy (Bucket Policy)** directly to the S3 bucket (using `aws s3api`, not `aws iam`) granting `AppBackendRole` read access:

```bash
cat <<EOF > bucket-allow.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAppBackendRoleRead",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:role/AppBackendRole"
      },
      "Action": [
        "s3:ListBucket",
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::${BUCKET}",
        "arn:aws:s3:::${BUCKET}/*"
      ]
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "${BUCKET}" \
  --policy file://bucket-allow.json \
  --profile admin
```

Test using your `backend-role` CLI profile:

```bash
aws s3 ls "s3://${BUCKET}" --profile backend-role
aws s3 cp "s3://${BUCKET}/secret.txt" - --profile backend-role
# Output: secret-config=true  (SUCCEEDS via same-account OR logic even with ZERO identity permissions!)
```

#### Scenario B: Identity Policy `Allow` + Resource Policy `Explicit Deny` → **DENY**

Now flip it: re-attach `AmazonS3ReadOnlyAccess` to `AppBackendRole`, but put an **Explicit Deny** on the S3 Bucket Policy:

```bash
aws iam attach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess \
  --profile admin

cat <<EOF > bucket-deny.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAppBackendRoleRead",
      "Effect": "Deny",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:role/AppBackendRole"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "${BUCKET}" \
  --policy file://bucket-deny.json \
  --profile admin
```

Re-test reading the file:

```bash
aws s3 cp "s3://${BUCKET}/secret.txt" - --profile backend-role
# Output: fatal error: An error occurred (403) when calling the HeadObject operation: Forbidden
```

Even with `AmazonS3ReadOnlyAccess` attached to the role, the Bucket Policy's Explicit Deny overrides it immediately.

---

## 6. Pro Troubleshooting: Debugging `AccessDenied` in 5 Seconds

When an AWS CLI command fails with `AccessDenied`, do not guess whether it was an Identity Policy, a Trust Policy, an SCP, or a Bucket Policy. Check the end of the error message—AWS prints an **`authorization id`** (for example, `110e6t4lt0ty9s8wrttyi5zqe`).

Query it directly from your terminal with your admin profile (match `--region` to the region in the error URL):

```bash
aws iam-toolbox get-request-authorization-details \
  --region us-east-1 \
  --authorization-id <PASTE_AUTHORIZATION_ID> \
  --profile admin
```

Read the JSON output using this two-part rule:

* **Top section (`evaluations`):** The scoreboard—shows `evaluatedEffect` (`EXPLICIT_DENY` or `IMPLICIT_DENY`) and `matchedPolicies`.
* **Bottom section (`policies`):** The directory—maps each `uri` (such as `inline:77d41196...`) to its policy type (`IDENTITY_BASED_POLICY`, `RESOURCE_BASED_POLICY`, `SERVICE_CONTROL_POLICY`, or `RESOURCE_CONTROL_POLICY`) and attachment target.

| If `evaluatedEffect` is... | How to find the culprit |
| :--- | :--- |
| **`EXPLICIT_DENY`** | **Read top-down:** Find the statement marked `"evaluatedEffect": "DENY"` in `matchedPolicies`, grab its `uri`, and look it up in `policies` below. |
| **`IMPLICIT_DENY`** | **Read bottom-up:** Check which required policy category in `policies` (e.g., `IDENTITY_BASED_POLICY` or `RESOURCE_BASED_POLICY`) is completely missing an `ALLOW` in `matchedPolicies` above. |

---

## 7. Equivalence & Production Decision Guide: When to Use Which

### 7.1 Same-Account Equivalence (Resource Policy ↔ Permissions Policy)

Within the **same AWS account**, an `Allow` Resource-Based Policy and an Identity-Based Permissions Policy produce the exact same effective access: removing the `"Principal"` block from the Bucket Policy and attaching it to the IAM Role yields identical behavior.

**Option A — Resource Policy** *(attached to the S3 bucket, requires `"Principal"`)*:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAppBackendRoleRead",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/AppBackendRole" },
      "Action": ["s3:ListBucket", "s3:GetObject"],
      "Resource": [
        "arn:aws:s3:::ep03-policy-lab-123456789012",
        "arn:aws:s3:::ep03-policy-lab-123456789012/*"
      ]
    }
  ]
}
```

**Option B — Permissions Policy** *(attached to `AppBackendRole`, **NO `"Principal"`**)*:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAppBackendRoleRead",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetObject"],
      "Resource": [
        "arn:aws:s3:::ep03-policy-lab-123456789012",
        "arn:aws:s3:::ep03-policy-lab-123456789012/*"
      ]
    }
  ]
}
```

### 7.2 Production Decision Matrix

| Use Case | Recommended Policy | Why? |
| :--- | :--- | :--- |
| **Day-to-day team & app permissions** (90% of rules) | **Identity-based Policy** (on IAM Roles / Groups) | Centralized in IAM—easy to answer *"What can `AppBackendRole` access?"* without auditing dozens of bucket policies. |
| **Resource-level security guardrails** (enforce HTTPS-only via `aws:SecureTransport`, restrict to VPC Endpoint, block unencrypted uploads) | **Resource-based Policy** (e.g., S3 Bucket Policy) | Protects the resource regardless of how many roles exist or how broad their IAM permissions are. |
| **Direct cross-account data sharing** (S3, SQS, SNS, KMS) | **Both** (Identity + Resource Policy) | Required by cross-account **AND** logic; avoids calling `sts:AssumeRole` when a workload only needs to read/write a shared bucket or queue. |
| **AWS services writing to your resource** (CloudTrail → S3, ALB logs → S3, SNS → SQS) | **Resource-based Policy** | AWS service principals (e.g., `cloudtrail.amazonaws.com`) have no IAM user in your account to attach an Identity Policy to. |

---

## 8. Lab Cleanup

```bash
aws s3 rm "s3://${BUCKET}/secret.txt" --profile admin
aws s3 rb "s3://${BUCKET}" --profile admin
rm -f revoke-older-sessions.json bucket-allow.json bucket-deny.json secret.txt
```

---

## 9. Summary Checklist for Cloud Architects

1. **Writing a policy for S3, KMS, SQS, or Role Trust?** Include `"Principal"`.
2. **Writing an IAM Role Trust Policy specifically?** Include `"Principal"` and `"Action"`, and **omit `"Resource"`**.
3. **Writing a policy for Users, Groups, Roles, Session Policies, Boundaries, or SCPs?** Exclude `"Principal"`.
4. **Need reusability and version control?** Choose **Customer Managed Policies** over Inline Policies.
5. **Need to stop an active compromised `ASIA...` session immediately?** Attach an `Explicit Deny` on `aws:TokenIssueTime`—removing the user from a group alone only blocks future `AssumeRole` calls.
6. **Hit an unexpected `AccessDenied`?** Run `aws iam-toolbox get-request-authorization-details`—read top-down for `EXPLICIT_DENY`, bottom-up for `IMPLICIT_DENY`.

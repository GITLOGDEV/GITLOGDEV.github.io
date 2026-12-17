---
title: "AWS IAM Policy Architecture: Identity vs. Resource Policies & the Principal Binary Rule"
date: 2026-11-22T12:50:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "Cloud Security", "Architecture", "DevOps"]
aliases: ["/posts/aws-policy/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A definitive architectural breakdown of AWS IAM JSON policies: the universal binary rule governing the 'Principal' element, structural classification across Identity vs Resource policies, trust policies, session policies, boundaries, SCPs, and managed vs inline attachment models."
---

## Official Documentation References
* [AWS IAM User Guide: Identity-based policies and resource-based policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_identity-vs-resource.html)
* [AWS IAM Policy Reference: JSON Policy Elements: Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS IAM User Guide: Cross-Account Resource Access](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_cross-account.html)

---

## 1. The Core Mental Model: The Universal Binary Rule

AWS IAM policy evaluation often appears complex due to the variety of names AWS assigns to policies: *Bucket Policies, Trust Policies, Managed Policies, Inline Policies, Permissions Boundaries, Session Policies, and Service Control Policies (SCPs)*.

However, beneath the terminology, every single AWS IAM JSON policy adheres to a single, strict structural binary rule:

> **The Universal Binary Rule:**  
> A policy statement either **MUST have a `"Principal"`** (because it is attached to a resource or role door), or it **must NOT have a `"Principal"`** (because it attaches to an identity or session).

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

According to the [official AWS IAM documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html):
* **Resource-side (`"Principal"` is mandatory):** When a policy is placed directly on an entity (such as an S3 bucket, an SQS queue, or the "front door" of an IAM Role), AWS does not know who is knocking. You must explicitly define who has permission to enter.
* **Identity-side (`"Principal"` is forbidden):** When a policy is attached to an IAM user, group, or assumed role session, the caller's identity is already established by context. Specifying a `"Principal"` in an identity policy results in a syntax validation error (`MalformedPolicyDocument`).

---

## 2. Structural Policy Matrix

Every AWS policy type maps directly into these two architectural categories:

| Structural Group | Policy Name | Where It Attaches | What It Does |
| :--- | :--- | :--- | :--- |
| **Must Have `"Principal"`**<br>*(Resource-based)* | **Trust Policy** | An IAM Role (`AssumeRolePolicyDocument`) | Controls **who** can call `sts:AssumeRole` (or federated STS APIs) to assume that role. |
| **Must Have `"Principal"`**<br>*(Resource-based)* | **Resource Policy** | An S3 Bucket, KMS Key, SQS Queue, Secrets Manager Secret, etc. | Controls **who** can interact with that specific resource directly. *(Always inline, never managed).* |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Permissions Policy** | An IAM User, IAM Group, or IAM Role | Grants **what** actions that identity is permitted to perform (Managed or Inline). |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Session Policy** | Passed dynamically via `aws sts assume-role --policy` | Temporarily down-scopes a role's permissions for a single STS session (intersection filter). |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Permissions Boundary** | An IAM User or IAM Role | Sets the **maximum permission ceiling** that the identity can never exceed. |
| **No `"Principal"`**<br>*(Identity / Guardrail)* | **Service Control Policy (SCP)** | An AWS Organization Root, OU, or Account | Sets hard, account-wide guardrails for all IAM users and roles across an AWS account. |

### 2.1 Field-by-Field Cheat Sheet & the `"Resource"` Nuance

When authoring JSON policies quickly, remember the exact JSON element formula for the three everyday policy types:

| Policy Type | Attached To | Required Fields (besides `"Effect"`) | Think of It As... |
| :--- | :--- | :--- | :--- |
| **1. Trust Policy** *(special resource policy)* | **IAM Role only** | `"Principal"` + `"Action"` *(**NO `"Resource"`** — the role itself is implicitly the resource)* | *"Who can enter this Role?"* |
| **2. Permissions Policy** *(identity-based)* | **User, Group, or Role** | `"Action"` + `"Resource"` *(**NO `"Principal"`** — the attached identity is implicitly the caller)* | *"What can this identity do?"* |
| **3. Resource-Based Policy** *(S3, SQS, KMS, SNS, Lambda, etc.)* | **The AWS Resource itself** | `"Principal"` + `"Action"` + `"Resource"` | *"Who can touch this resource?"* |

> **Two Key Edge Cases to Remember:**
> 1. **Optional `"Condition"`:** All three policy types can include a `"Condition"` block (e.g., require MFA, restrict to a specific IP, or check `aws:PrincipalOrgID`).
> 2. **Trust Policy vs. S3 / KMS / SQS / SNS `"Resource"`:**
>    * **Trust Policy:** AWS **forbids** `"Resource"` in the JSON — you must omit it completely.
>    * **S3 Bucket Policy:** AWS **requires** `"Resource"`, and bucket-level actions (like `s3:ListBucket`) target the bucket ARN (`arn:aws:s3:::bucket-name`), whereas object-level actions (like `s3:GetObject`) target the object ARN (`arn:aws:s3:::bucket-name/*`).
>    * **KMS Key Policy / SQS / SNS:** Still requires `"Resource"` — often `"*"` for KMS (meaning *"this KMS key itself"*), or the queue/topic ARN for SQS/SNS.

---

## 3. Structural Group 1: Policies That MUST Have `"Principal"`

### 3.1 IAM Role Trust Policies (The Role's "Front Door")
An IAM role is unique: it is both an **identity** (when assumed) and a **resource** (before being assumed). The Trust Policy acts as the security guard at the role's door.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAccountAssumeRole",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111122223333:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "EXAMPLE-EXTERNAL-ID-STRING"
        }
      }
    }
  ]
}
```

> **Deep-Dive Nuance — Deleted Role ARNs:**  
> When you save a Trust Policy specifying an IAM Role ARN in the `"Principal"` element, AWS internally converts that ARN into the role's immutable Unique Principal ID (e.g., `AROA...`). If you delete and recreate an IAM role with the exact same name, the trust relationship **breaks** because the new role receives a new internal ID. You must re-save the Trust Policy to restore trust.

### 3.2 Resource Policies (S3, KMS, SQS, Secrets Manager)
Resource policies attach directly to services that support them. As noted in the [AWS IAM Resource Policies Guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_identity-vs-resource.html), **resource-based policies are inline only, not managed**.

#### Case A: Granting Direct Access from the Bucket Side (Zero User Permissions)
Suppose IAM user `dev-alice` has **zero** permissions policies attached to her user and does **not** assume any role. Normally, reading a bucket fails immediately with `AccessDenied`:

```bash
# 1. Create a test bucket and upload an object (as Admin)
aws s3 mb s3://iam-resource-lab-111122223333 --region us-east-1
echo "Top secret data" > /tmp/secret.txt
aws s3 cp /tmp/secret.txt s3://iam-resource-lab-111122223333/secret.txt

# 2. Test as unprivileged dev-alice -> fails with AccessDenied
aws s3 cp s3://iam-resource-lab-111122223333/secret.txt - --profile dev-alice
```

Now attach a **Resource-Based Policy** directly to the S3 bucket (notice we use `aws s3api`, not `aws iam`, and explicitly specify `"Principal"`, `"Action"`, and both bucket/object `"Resource"` ARNs):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAliceReadThisBucket",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111122223333:user/dev-alice"
      },
      "Action": [
        "s3:ListBucket",
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::iam-resource-lab-111122223333",
        "arn:aws:s3:::iam-resource-lab-111122223333/*"
      ]
    }
  ]
}
```

```bash
# 3. Apply the policy to the bucket (no changes to dev-alice at all!)
aws s3api put-bucket-policy \
  --bucket iam-resource-lab-111122223333 \
  --policy file:///tmp/bucket-policy.json

# 4. Retry as dev-alice -> succeeds via single-account OR evaluation logic
aws s3 ls s3://iam-resource-lab-111122223333 --profile dev-alice
aws s3 cp s3://iam-resource-lab-111122223333/secret.txt - --profile dev-alice

# 5. Cleanup
aws s3 rb s3://iam-resource-lab-111122223333 --force
```

#### Case B: Resource-Wide `Deny` Guardrail (Enforce HTTPS Only)
A single `Deny` statement on the bucket protects it from **all** callers—even administrators—regardless of how many IAM users or roles exist in the account:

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

---

## 4. Structural Group 2: Policies That Must NOT Have `"Principal"`

### 4.1 Permissions Policies: Managed vs. Inline
Permissions policies define what an authenticated identity is permitted to do. Neither flavor allows a `"Principal"` key:

```text
                           PERMISSIONS POLICIES
                                    │
           ┌────────────────────────┴────────────────────────┐
           ▼                                                 ▼
    MANAGED POLICIES                                  INLINE POLICIES
 • Standalone first-class IAM object               • Embedded directly in identity
 • Possesses unique ARN                            • No independent ARN / lifecycle
 • Reusable across hundreds of roles/users         • 1-to-1 tight coupling
 • Supports versioning & instant rollbacks         • Deleted automatically with entity
 • Attached via: `attach-role-policy`              • Injected via: `put-role-policy`
```

#### Managed Policy Example:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowDynamoDBReadOnly",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan"
      ],
      "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/ExampleTable"
    }
  ]
}
```

### 4.2 Session Policies
Passed at runtime when requesting temporary credentials via STS. They act as an intersection filter:

$$\text{Effective Permissions} = \text{Identity Permissions} \cap \text{Session Policy}$$

```bash
aws sts assume-role \
  --role-arn "arn:aws:iam::111122223333:role/ExampleWorkerRole" \
  --role-session-name "example-batch-session" \
  --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket-name/*"}]}'
```

### 4.3 Permissions Boundaries & SCPs
* **Permissions Boundary:** Attached to users or roles to enforce that junior administrators cannot elevate their own privileges beyond a predefined ceiling.
* **Service Control Policy (SCP):** Attached to AWS Organizations nodes. An SCP never grants permissions; it acts as an account-wide filter that restricts the maximum possible permissions for all IAM entities inside that account.

---

## 5. Evaluation Logic: Single-Account vs. Cross-Account

The [AWS Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) operates under distinct rules depending on whether the request is local or cross-account:

```text
                     [ Incoming API Request ]
                                │
                                ▼
                   ┌───────────────────────────┐
                   │  Is there an EXPLICIT     │── YES ──► [ REJECT / DENY ]
                   │  DENY in ANY policy?      │
                   └───────────────────────────┘
                                │ NO
                                ▼
                   ┌───────────────────────────┐
                   │ Allowed by SCP & Boundary?│── NO ───► [ REJECT / DENY ]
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

### The Official AWS Evaluation Nuance:
1. **Single-Account "OR" Logic:** If an IAM user (e.g. *User A* in the AWS documentation example) has an identity policy granting read access to S3, but the S3 bucket policy also grants write access to *User A*, the user receives **both read and write access**. Furthermore, if an identity has **no** identity-based policy at all, but the bucket policy explicitly allows them, access is granted.
2. **Explicit Deny Trumps Everything:** If a resource policy has an explicit `Deny`, even an identity policy with `AdministratorAccess` cannot override it.
3. **Cross-Account "AND" Logic:** The caller must be permitted by their own account's identity policy **AND** permitted by the target resource's resource policy.

---

## 6. Resource vs. Permissions Policy: Equivalence & When to Use Which

### 6.1 Converting a Resource Policy to a Permissions Policy (Same Account)
Within the **same AWS account**, an `Allow` Resource-Based Policy and an Identity-Based Permissions Policy are interchangeable: removing the `"Principal"` block from the S3 Bucket Policy and attaching it to the user, group, or role produces the exact same effective access.

**Option A — Resource Policy** *(attached to the S3 bucket, requires `"Principal"`)*:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAliceReadThisBucket",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/dev-alice" },
      "Action": ["s3:ListBucket", "s3:GetObject"],
      "Resource": [
        "arn:aws:s3:::iam-resource-lab-111122223333",
        "arn:aws:s3:::iam-resource-lab-111122223333/*"
      ]
    }
  ]
}
```

**Option B — Permissions Policy** *(attached to `dev-alice` or `AppBackendRole`, **NO `"Principal"`**)*:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAliceReadThisBucket",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetObject"],
      "Resource": [
        "arn:aws:s3:::iam-resource-lab-111122223333",
        "arn:aws:s3:::iam-resource-lab-111122223333/*"
      ]
    }
  ]
}
```

```bash
aws iam put-user-policy \
  --user-name dev-alice \
  --policy-name AllowAliceReadThisBucket \
  --policy-document file://permission-policy.json
```

### 6.2 Architectural Rule of Thumb: Which One Should You Choose?

* **Same-account users, groups, and application roles → Prefer Permissions Policies (Option B).**  
  Manage internal employee and workload access on IAM Roles and Groups rather than cluttering individual S3 bucket policies with dozens of user ARNs.
* **Cases where Permissions Policies CANNOT replace Resource Policies (Use Option A):**
  1. **AWS Service → Your Resource:** Services like CloudTrail (writing logs to S3) or SNS (pushing events to SQS) do not have IAM Users you can attach Option B to—you must use a Resource Policy with `"Principal": {"Service": "..."}`.
  2. **Cross-Account Resource Sharing:** Granting another AWS account direct access to a bucket, queue, or KMS key requires the target resource's policy to explicitly trust that external account (**AND** logic).
  3. **Resource-Wide `Deny` Guardrails:** Enforcing security invariants (such as HTTPS-only via `aws:SecureTransport` or restricting access to a specific VPC Endpoint) on the resource itself protects it from every caller in one place.

---

## 7. Summary Checklist for Cloud Architects

1. **Writing a policy for S3, KMS, SQS, or Role Trust?** Include `"Principal"`.
2. **Writing a policy for Role Trust specifically?** Include `"Principal"` and `"Action"`, and **omit `"Resource"`**.
3. **Writing a policy for Users, Groups, Roles, Boundaries, or SCPs?** Exclude `"Principal"`.
4. **Need reusability and version control?** Choose **Customer Managed Policies** over Inline Policies.
5. **Need tight least-privilege for automated jobs?** Pass a **Session Policy** during `sts:AssumeRole`.

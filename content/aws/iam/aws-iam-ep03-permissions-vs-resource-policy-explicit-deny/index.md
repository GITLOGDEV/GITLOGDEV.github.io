---
title: "AWS IAM EP03 | Permissions Policy vs. Resource Policy: Two-Role Collision Lab, Managed Policies & 5-Second Debugging"
date: 2026-12-25T12:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "S3", "Resource Policy", "Permissions Policy", "Managed Policy", "Explicit Deny", "Cloud Security"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
aliases: ["/aws/iam/aws-policy/", "/posts/aws-policy/"]
summary: "Episode 3 of the AWS IAM series: bridging from EP02's MFA-protected AssumeRole door to real resource permissions—why production splits multiple Roles, IAM Groups vs. Customer Managed Policies (multi-service bundling), the two JSON policy templates behind all AWS policies (including SCP & RCP), a 4-round side-by-side S3 collision lab (AppBackendRole vs. QARole), and 5-second AccessDenied debugging."
---

## Official Documentation & Series Links
* **Previous Episodes:**
  * [AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/)
  * [AWS IAM EP02 | AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, MFA Hardening, and Session Revocation](/aws/iam/aws-iam-ep02-assume-role-root-vs-user-deep-dive/)
* [AWS IAM User Guide: Identity-based policies and resource-based policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_identity-vs-resource.html)
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS IAM User Guide: Managed policies and inline policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html)
* [Amazon S3 User Guide: Bucket policy examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html)

---

## 1. The Bridge from EP02: The Door Is Open—Now Who Controls the Room?

In **EP02**, we built the front door: `:root` Trust Policies, IAM Groups (`BackendTeam`) holding the `sts:AssumeRole` key, MFA protection on the role entrance, and emergency `Revoke active sessions` (`Effect: "Deny"` on `aws:TokenIssueTime`).

Once an engineer assumes a role and walks through that door, the Trust Policy's job is done. If the role has no permissions attached, the room is completely empty—every S3 or EC2 call hits `AccessDenied`.

That brings us to **Episode 03**:
1. In real production, **why don't we put everyone in one Role**, and how do **IAM Groups**, **Roles**, and **Managed Policies** fit together?
2. What is the real difference between an **Identity-based (Permissions) Policy** and a **Resource-based Policy**?
3. When both policies collide across two different roles (`AppBackendRole` vs. `QARole`), **who wins—and how do you debug `AccessDenied` in 5 seconds?**

---

## 2. The Two Policy Families: Identity-Based vs. Resource-Based

When engineers first open AWS IAM, the list of policy names looks intimidating: Permissions Policies, Bucket Policies, Trust Policies, SCPs, RCPs, Permissions Boundaries, and Session Policies.

Here is the shortcut that unlocks all of them: **under the hood, every single AWS IAM JSON policy uses the exact same grammar and splits into just two structural families**—determined by **where it attaches** and whether it has a **`"Principal"`** field.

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
   ├── Resource Policy (S3, KMS, SQS, etc.)        ├── Session Policy (STS AssumeRole)
   ├── Resource Control Policy (RCP)               ├── Permissions Boundary
   └── VPC Endpoint Policy                         └── Service Control Policy (SCP)
```

* **Resource-side (`"Principal"` is mandatory):** When a policy sits directly on a resource (an S3 bucket, an SQS queue, or the front door of an IAM Role), AWS does not know who is knocking—you must explicitly specify who is allowed or denied.
* **Identity-side (`"Principal"` is forbidden):** When a policy attaches to an IAM user, group, or role, the caller's identity is already established by context. Including `"Principal"` triggers a `MalformedPolicyDocument` validation error.

```text
+-----------------------------------+         +-----------------------------------+
|   FAMILY 1: IDENTITY-BASED        |         |   FAMILY 2: RESOURCE-BASED        |
|   (Permissions Policy)            |         |   (S3 Bucket / Trust Policy)      |
|                                   |         |                                   |
| Attached to: User, Group, Role    | ------> | Attached to: S3, Role, KMS, SQS   |
| Answers: "What can I do?"         | Request | Answers: "Who can touch me?"      |
| Principal field? NO               |         | Principal field? YES (Required)   |
+-----------------------------------+         +-----------------------------------+
```

### 2.1 Side-by-Side Comparison

| Feature | Identity-Based (Permissions) Policy | Resource-Based Policy |
| :--- | :--- | :--- |
| **Attached to** | IAM Users, Groups, or Roles | AWS Resources (S3 Buckets, IAM Roles, KMS Keys, SQS Queues, SNS Topics, Lambda Functions) |
| **Core question** | *"What actions can this identity perform on which resources?"* | *"Which principals are allowed or denied access to this resource?"* |
| **`Principal` element** | **Not allowed** (implied by the attached User/Group/Role) | **Required** (must explicitly name who is allowed or denied) |
| **How it is managed** | AWS Managed, Customer Managed, or Inline *(see Section 3)* | Always **inline** directly on the resource itself (no managed policy library) |
| **Direct cross-account access** | Cannot grant access to another account's resource alone | Can grant direct cross-account access without `AssumeRole` (e.g., S3, SQS) |

### 2.2 Spot the Difference in JSON (No `Principal` vs. Required `Principal`)

**Family 1 — Identity-Based Policy (attached to `AppBackendRole` — NO `Principal`):**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowLabBucketRead",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::ep03-policy-lab-123456789012/*"
    }
  ]
}
```

**Family 2 — Resource-Based Policy (attached to the S3 Bucket — REQUIRES `Principal`):**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowQARoleRead",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:role/QARole"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::ep03-policy-lab-123456789012/*"
    }
  ]
}
```

> **Aha! Moment from EP01 & EP02:**
> An IAM Role's **Trust Policy** (`AssumeRolePolicyDocument`) is actually a **Resource-Based Policy** (Family 2) attached to the Role itself—that is why it requires a `"Principal"` block. The Role is the resource being protected, and `sts:AssumeRole` is the action.

### 2.3 Field-by-Field Cheat Sheet & the `"Resource"` Nuance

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

### 2.4 Resource-Side Nuances: The Deleted Role ARN Trap

When you save a **Trust Policy** or **S3 Bucket Policy** referencing a specific IAM Role ARN in `"Principal"`, AWS internally converts that ARN into the role's immutable **Unique Principal ID** (e.g., `AROA...`).

If you later delete and recreate the role with the exact same name, the recreated role receives a **new** `AROA...` ID, and the Bucket Policy or Trust Policy silently **breaks** until you re-save it with the new ARN.

### 2.5 Where Do SCPs, RCPs, Permissions Boundaries & Session Policies Fit?

AWS separates policies into **Grantors** (which actually give permissions) and **Guardrails** (which only cap maximum permissions or issue an Explicit Deny—they **never** grant permissions on their own). Even the guardrails reuse the exact same two JSON templates:

| Role in AWS | Policy Type | Underlying JSON Template | Purpose |
| :--- | :--- | :--- | :--- |
| **Grantor** *(EP03 Focus)* | **Identity-based Policy** | **Template A** *(No `Principal`)* | Grants permissions to Users, Groups, and Roles |
| **Grantor** *(EP03 Focus)* | **Resource-based Policy** | **Template B** *(Has `Principal`)* | Grants/denies access directly on S3, Role Trust, KMS, SQS, etc. |
| **Guardrail** *(Cannot grant alone)* | **SCP** / **Permissions Boundary** / **Session Policy** | **Template A** *(No `Principal`)* | Sets upper permission ceiling on the identity side |
| **Guardrail** *(Cannot grant alone)* | **RCP** / **VPC Endpoint Policy** | **Template B** *(Has `Principal`)* | Sets upper ceiling on the resource/network side (e.g., org-wide HTTPS-only S3) |

* **Session Policy:** Passed dynamically at runtime via `aws sts assume-role --policy` to down-scope a single STS session via intersection (`Effective Permissions = Identity Permissions ∩ Session Policy`):
  ```bash
  aws sts assume-role \
    --role-arn "arn:aws:iam::123456789012:role/AppBackendRole" \
    --role-session-name "batch-readonly-job" \
    --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket-name/*"}]}'
  ```
* **Permissions Boundary:** Attached to an IAM User or Role to cap the maximum permissions that identity can ever hold (even if a broader permissions policy is attached).
* **Service Control Policy (SCP):** Attached at the AWS Organizations Root, OU, or Account level to cap maximum effective permissions across an entire account.

---

## 3. Production Architecture: Groups, Roles & How to Manage Identity Policies

Now that the two main policy families are clear, let's see how real production teams organize **Identity-Based Policies** at scale using **IAM Groups**, **multiple Roles**, and **Managed Policies**.

```text
[People / Teams]         [Front Door Keys]          [Isolated Roles]             [Reusable Permission Bundles]
                                                   (Trust + Permissions)
dev-test ──┬──► Group: BackendTeam ──(AssumeRole)──► AppBackendRole ◄───┐
           │     (Users ONLY)                        (Dev/Backend)      │
           │                                                            ├── Customer Managed Policy
           └──► Group: QATeam      ──(AssumeRole)──► QARole         ◄───┘   (Bundles S3 + EC2, etc.)
                 (Users ONLY)                        (QA/Audit)
                                                        │
                                                        ▼  API Request
                                             +-----------------------+
                                             |   S3 Bucket Resource  |
                                             | (Resource Policy sits |
                                             |  directly on bucket)  |
                                             +-----------------------+
```

### 3.1 Why Production Splits Multiple IAM Roles (Instead of One Shared Role)
An IAM Role is not "the company's single front door"—it is a **job-specific uniform**:
* **Least privilege & blast radius:** A read-only engineer (`ReadOnlyRole`), a backend app (`AppBackendRole`), a QA tester (`QARole`), and a payment service (`PaymentLambdaRole`) should never share one bucket of permissions.
* **Different callers require different Trust Policies:** Humans authenticate via IAM/SSO, EC2 trusts `ec2.amazonaws.com`, Lambda trusts `lambda.amazonaws.com`, and GitHub Actions trusts OIDC.
* **Safer emergency revocation:** Remember from EP02 that **Revoke active sessions** invalidates *every* older session on that role. If 100 people and 50 services share one role, revoking one leaked token takes down the entire company.

### 3.2 IAM Group vs. Managed Policy (Do NOT Mix Them Up!)
A very common misconception is: *"Can I put business permissions in a new IAM Group and add my Role to that Group?"*

**No.** AWS enforces a hard boundary:
* **IAM Groups bundle *people* (IAM Users only):** Groups **cannot** contain IAM Roles, and Groups cannot be nested inside other Groups. In a Role-based architecture, Groups sit *outside* the door and only hold `sts:AssumeRole` permissions (so adding/removing a user never touches a Role's Trust Policy, and business permissions never leak onto static `AKIA...` keys).
* **Managed Policies bundle *permissions*:** Want 5 different Roles to share the same S3 + EC2 access without copy-pasting JSON? Create **one Customer Managed Policy** and attach it to all 5 Roles.
* **Can one Managed Policy combine multiple AWS services (like S3 + EC2)?** **Yes.** Inside a single policy's `"Statement": [ ... ]` array, you write one Statement scoped tightly to your S3 bucket ARN and a second Statement for EC2 actions.

### 3.3 Three Ways to Manage Identity-Based Policies (And Their Quotas)

Remember: the three management options below apply **only to Family 1 (Identity-Based Policies)**—Resource-Based Policies are always inline on the resource itself.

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

| Management Method | Reusable Across Roles? | Version History & Rollback? | CLI Workflow (Add / Remove) | Production Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Customer Managed Policy** | **Yes** (attach 1 policy to N roles) | **Yes** (up to **5 saved versions** at a time; never auto-overwrites) | `create-policy` → `attach-role-policy` / `detach-role-policy` → `delete-policy` | **Production default** — least privilege, versioned, Terraform-friendly |
| **AWS Managed Policy** *(e.g., `AmazonS3ReadOnlyAccess`)* | Yes | Managed by AWS (read-only) | `attach-role-policy` / `detach-role-policy` | Great for labs; often **too broad** for production (e.g., reads *every* bucket) |
| **Inline Policy** *(embedded 1:1 on a Role)* | **No** | **No** (overwrites directly) | `put-role-policy` / `delete-role-policy` | Reserve strictly for 1:1 lifecycle rules like `AWSRevokeOlderSessions` |

#### Key Differences & When to Use Each

* **Customer Managed Policy (Your Production Default):** Standalone, reusable, and **versioned** (up to **5 saved versions** at a time: `v1`–`v5`). Updating the default version propagates automatically to every Role attached to it, and if a change breaks production you can roll back to a previous version in one command without touching any Role. Use this for almost all application and team permissions.
* **AWS Managed Policy (Fast Start, Broad Scope):** Pre-built and maintained by AWS (e.g., `AmazonS3ReadOnlyAccess`). Great for quick labs or standard read-only roles, but you cannot edit it and it often grants broader access than least privilege allows (for example, all buckets instead of one bucket).
* **Inline Policy (Strict 1:1 Coupling):** Embedded directly inside a single Role with no reuse and no version history (overwrites directly)—if you delete the Role, the policy disappears with it. Reserve it strictly for role-specific lifecycle or emergency rules like `AWSRevokeOlderSessions`.

#### CLI Lifecycle Symmetry: Adding, Inspecting & Removing Each Policy Type

Notice how cleanly the AWS CLI commands mirror each other across the three identity policy types—including how you **list** and **read** their JSON documents (once attached to a Role, Customer Managed and AWS Managed Policies use the exact same inspection commands):

| Policy Type | Steps to Add | Steps to List & Read JSON | Steps to Remove |
| :--- | :--- | :--- | :--- |
| **Customer Managed Policy** | **2 steps:** `create-policy` → `attach-role-policy` | **List:** `list-attached-role-policies`<br>**Read JSON (2 steps):** `get-policy` *(find `DefaultVersionId`)* → `get-policy-version` | **2 steps:** `detach-role-policy` from **every** attached Role → `delete-policy` |
| **AWS Managed Policy** | **1 step:** `attach-role-policy` *(already built by AWS)* | **List:** `list-attached-role-policies`<br>**Read JSON (2 steps):** `get-policy` → `get-policy-version` | **1 step:** `detach-role-policy` *(AWS Managed Policies themselves cannot be deleted)* |
| **Inline Policy** | **1 step:** `put-role-policy` *(embedded directly on Role)* | **List:** `list-role-policies` *(no `attached`)*<br>**Read JSON (1 step):** `get-role-policy` | **1 step:** `delete-role-policy` |

**Inspecting Policies on `AppBackendRole` (Managed vs. Inline):**

```bash
# 1. Managed Policies (Customer + AWS Managed): list -> get default version -> read JSON
aws iam list-attached-role-policies \
  --role-name AppBackendRole \
  --profile admin

aws iam get-policy \
  --policy-arn arn:aws:iam::123456789012:policy/AppSharedS3ReadPolicy \
  --profile admin

aws iam get-policy-version \
  --policy-arn arn:aws:iam::123456789012:policy/AppSharedS3ReadPolicy \
  --version-id v1 \
  --profile admin

# 2. Inline Policies: list -> read JSON in 1 step (no version ID)
aws iam list-role-policies \
  --role-name AppBackendRole \
  --profile admin

aws iam get-role-policy \
  --role-name AppBackendRole \
  --policy-name AWSRevokeOlderSessions \
  --profile admin
```

**3 CLI Gotchas That Trip People Up:**
* **`attached` vs. no `attached`:** Any command with **`attached`** (`list-attached-role-policies`) queries **Managed Policies** only; without **`attached`** (`list-role-policies`) queries **Inline Policies** only. Neither command shows the other—run **both** when auditing a Role's full permissions.
* **Why Managed Policies take 1 extra step to read JSON:** Managed Policies are versioned (`v1`, `v2`, …), so you first call `get-policy` to find `DefaultVersionId`, then `get-policy-version` to fetch that version's JSON. Inline Policies have no versions, so `get-role-policy` returns the JSON directly.
* **Account-wide lookup & User/Group swap:** To list all Customer Managed Policies in your account repository (independent of any Role), run `aws iam list-policies --scope Local`. When targeting a User or Group instead of a Role, swap `role` for `user` or `group` (`list-attached-user-policies`, `list-user-policies`, `get-user-policy`, `put-group-policy`, etc.).

#### Policy Size Limits, Quotas & Scaling Past 6,144 Characters

Every Customer Managed Policy has a **fixed hard limit of 6,144 characters** (3× the Role Trust Policy default of 2,048 characters) and cannot be increased.

*(Note: AWS IAM counts characters **excluding spaces, indentation, and newlines**, so formatting your JSON cleanly never wastes quota.)*

| Policy Type | Character Limit (Excluding Whitespace) | Quota Increase Allowed? | Max Attached per Role |
| :--- | :--- | :--- | :--- |
| **Role Trust Policy** | Default **2,048** chars | **Yes** (up to **8,192** chars) | **1 only** *(cannot scale by attaching more)* |
| **Customer Managed Policy** | **6,144** chars per policy | **No** *(fixed hard limit)* | Default **20** *(combined AWS + Customer Managed; adjustable up to **25**)* |
| **Inline Policy** | **10,240** chars combined on a Role *(5,120 for Group / 2,048 for User)* | **No** | Unlimited count, capped by the **10,240** total character limit |

* **2026 Managed Policy Quota Update:** AWS raised the default number of Managed Policies per Role from 10 to **20** (combined AWS Managed + Customer Managed, adjustable up to **25**).
* **5-Version Limit Behavior:** A Customer Managed Policy holds up to **5 saved versions at a time** (`v1`, `v2`, ...). Exceeding 5 does **not** auto-overwrite—CLI calls fail with `LimitExceeded` until you delete an older non-default version (`delete-policy-version`), while Terraform handles cleanup automatically.

**What if bundling multiple services exceeds 6,144 characters?**
Unlike a Trust Policy—where each Role has only one document—you never need to cram every permission into a single Managed Policy:

* **Split by module across multiple Managed Policies (most common):** Put S3 + DynamoDB in `AppDataPolicy` and EC2 + CloudWatch in `AppOpsPolicy`, then attach both to `AppBackendRole`. With 20 policies per Role by default, you get **120,000+ characters** of effective capacity.
* **Compact your JSON:** Combine actions sharing the same `Resource` into one `Statement`, use prefix wildcards (e.g., `ec2:Describe*`), and omit non-essential `Sid` values.
* **Use tag-based access control (ABAC):** Instead of hardcoding dozens of bucket or resource ARNs, match resources dynamically with `aws:ResourceTag`—a few lines can replace thousands of characters.

In practice, bundling a few services like S3 + EC2 usually takes only a few hundred to ~2,000 characters—well below 6,144; if it ever grows larger, just split it into a second Managed Policy and attach both.

#### Customer Managed Policy Versioning & 1-Command Rollback

Because Customer Managed Policies support up to **5 saved versions** (with one active default version), you never overwrite a policy blindly in production:

```bash
# 1. Publish a new policy version (v2) and make it active across all attached Roles
aws iam create-policy-version \
  --policy-arn "${POLICY_ARN}" \
  --policy-document file://app-shared-s3-read-policy-v2.json \
  --set-as-default \
  --profile "${ADMIN_PROFILE}"

# 2. List all saved versions (v1, v2, ...)
aws iam list-policy-versions --policy-arn "${POLICY_ARN}" --profile "${ADMIN_PROFILE}"

# 3. Instant rollback to v1 if v2 causes an outage (no Role edits needed)
aws iam set-default-policy-version \
  --policy-arn "${POLICY_ARN}" \
  --version-id v1 \
  --profile "${ADMIN_PROFILE}"

# 4. Before hitting the 5-version limit (or before delete-policy), delete unused non-default versions
aws iam delete-policy-version \
  --policy-arn "${POLICY_ARN}" \
  --version-id v2 \
  --profile "${ADMIN_PROFILE}"
```

---

## 4. Policy Evaluation Precedence: 3 Tiers & The 4-Round Matrix

Every time a Role calls an AWS API, IAM resolves all applicable policies in **3 strict precedence tiers** (highest to lowest):

1. **Explicit Deny (Highest — Always Wins):** If **any** applicable policy (Identity, Resource, SCP, RCP, or Session Policy) matches `"Effect": "Deny"`, the request is immediately rejected—not even `AdministratorAccess` can override it.
2. **Explicit Allow (Middle):** With no Explicit Deny and no blocking guardrail, an explicit `Allow` passes according to same-account or cross-account rules below.
3. **Implicit Deny (Lowest — Default Fallback):** Every request starts denied by default. If nothing explicitly denies you *and* nothing explicitly allows you where required, AWS returns `IMPLICIT_DENY`.

### Same-Account vs. Cross-Account Logic
* **Same-Account Access = Union (OR Logic):** Inside the **same AWS account** (with no Explicit Deny or org guardrail), an `Allow` in **either** the Identity Policy **or** the Resource Policy is enough to succeed. *(Exception: `:root` delegation in an IAM Role Trust Policy requires both sides, as proven in EP02.)*
* **Cross-Account Access = Intersection (AND Logic):** When Account A's Role accesses Account B's S3 bucket, **both** Account A's Identity Policy **and** Account B's Bucket Policy must allow the action (excluding public/anonymous buckets).

---

## 5. Complete Hands-On Lab: Two-Role Policy Collision (`AppBackendRole` vs. `QARole`)

> **Prerequisites (Continuing from EP02):**
> * An admin CLI profile (`admin`, or swap in your MFA admin profile such as `admin-mfa`) in account `123456789012`.
> * From EP02: IAM user `dev-test` (with `[dev-test]` in `~/.aws/credentials`), IAM Group `BackendTeam` (allowing `sts:AssumeRole` on `AppBackendRole`), and `AppBackendRole` (with `:root` Trust Policy).
> * **Lab Shortcut Note:** In production, `BackendTeam` and `QATeam` hold different engineers. In this single-laptop lab, we add `dev-test` to **both** `BackendTeam` and `QATeam` so you can effortlessly switch between `--profile backend-role` and `--profile qa-role` from the same terminal.
> * Commands below use Bash syntax (Linux / macOS / WSL / Git Bash). Replace `123456789012` with your own AWS Account ID.

### Step 0: Set Up the Second Role (`QARole`), `QATeam`, Profiles & Test S3 Bucket

First, clear any leftover session variables, set your lab variables, and make sure `AppBackendRole` starts with a clean slate (no leftover EP02 S3 or revoke policies):

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE

ACCOUNT_ID="123456789012"
REGION="us-east-1"
BUCKET="ep03-policy-lab-${ACCOUNT_ID}"
ADMIN_PROFILE="admin"

BACKEND_ROLE="AppBackendRole"
QA_ROLE="QARole"
BACKEND_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${BACKEND_ROLE}"
QA_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${QA_ROLE}"
POLICY_NAME="AppSharedS3ReadPolicy"
POLICY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${POLICY_NAME}"

# Ensure dev-test is in BackendTeam and AppBackendRole starts with zero permissions
aws iam add-user-to-group --group-name BackendTeam --user-name dev-test --profile "${ADMIN_PROFILE}" 2>/dev/null || true
aws iam detach-role-policy --role-name "${BACKEND_ROLE}" --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess --profile "${ADMIN_PROFILE}" 2>/dev/null || true
aws iam delete-role-policy --role-name "${BACKEND_ROLE}" --policy-name AWSRevokeOlderSessions --profile "${ADMIN_PROFILE}" 2>/dev/null || true
```

Now create the second role **`QARole`** (same `:root` Trust Policy pattern as `AppBackendRole`) and its matching **`QATeam`** IAM Group:

```bash
cat <<EOF > qa-trust-policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustAccountRootDelegation",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::${ACCOUNT_ID}:root"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

aws iam create-role \
  --role-name "${QA_ROLE}" \
  --assume-role-policy-document file://qa-trust-policy.json \
  --description "EP03 comparison role for QA/Audit policy collision testing" \
  --profile "${ADMIN_PROFILE}"

cat <<EOF > qa-assume-policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAssumeQARole",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "${QA_ROLE_ARN}"
    }
  ]
}
EOF

aws iam create-group --group-name QATeam --profile "${ADMIN_PROFILE}"
aws iam put-group-policy \
  --group-name QATeam \
  --policy-name AllowAssumeQARole \
  --policy-document file://qa-assume-policy.json \
  --profile "${ADMIN_PROFILE}"
aws iam add-user-to-group --group-name QATeam --user-name dev-test --profile "${ADMIN_PROFILE}"
```

Configure two auto-assuming CLI profiles (`backend-role` and `qa-role`) in `~/.aws/config` and verify both identities switch cleanly:

```bash
aws configure set source_profile dev-test --profile backend-role
aws configure set role_arn "${BACKEND_ROLE_ARN}" --profile backend-role
aws configure set region "${REGION}" --profile backend-role

aws configure set source_profile dev-test --profile qa-role
aws configure set role_arn "${QA_ROLE_ARN}" --profile qa-role
aws configure set region "${REGION}" --profile qa-role

# (Optional: if you enforce MFA on dev-test's roles, also run:
# aws configure set mfa_serial arn:aws:iam::${ACCOUNT_ID}:mfa/dev-test-phone --profile backend-role
# aws configure set mfa_serial arn:aws:iam::${ACCOUNT_ID}:mfa/dev-test-phone --profile qa-role)

sleep 10

aws sts get-caller-identity --profile backend-role
aws sts get-caller-identity --profile qa-role
```

*Verify:* The first call prints `assumed-role/AppBackendRole/...` and the second prints `assumed-role/QARole/...`.

Finally, create the test S3 bucket and upload `secret.txt`:

```bash
aws s3 mb "s3://${BUCKET}" --region "${REGION}" --profile "${ADMIN_PROFILE}"
echo "prod-db-endpoint=orders-db.internal" > secret.txt
aws s3 cp secret.txt "s3://${BUCKET}/secret.txt" --profile "${ADMIN_PROFILE}"
```

> **Why we test with `aws s3api get-object` (not `aws s3 ls` or `aws s3 cp`):**
> * `aws s3 ls` (without a bucket name) calls account-level `s3:ListAllMyBuckets`, which **bypasses** individual S3 Bucket Policies.
> * `aws s3 cp` calls `HeadObject` first and only prints a generic `403 Forbidden`. Calling `aws s3api get-object` directly prints the **full AWS AccessDenied reason** (showing Implicit Deny vs. Resource-based Explicit Deny).

---

### Round 1: Baseline (Zero Identity Policy + Zero Resource Policy) → Both `IMPLICIT DENY`

Neither `AppBackendRole` nor `QARole` has any business permissions attached, and the bucket has no Bucket Policy:

```bash
echo "=== Round 1: AppBackendRole ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role

echo "=== Round 1: QARole ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role
```

**Expected Output (both roles fail identically):**
```text
An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::123456789012:assumed-role/AppBackendRole/... is not authorized to perform: s3:GetObject on resource: "arn:aws:s3:::ep03-policy-lab-123456789012/secret.txt" because no identity-based policy allows the s3:GetObject action
```

*(Note: IAM evaluates attached policies server-side on every API call—you do **not** need to clear `~/.aws/cli/cache/` between rounds; just wait ~10 seconds after IAM policy edits for propagation.)*

---

### Round 2: Identity-Based Policy Only (Customer Managed Policy Bundling S3 + EC2)

Create **one Customer Managed Policy** (`AppSharedS3ReadPolicy` — **Template A, no `Principal`**). Notice how a single Managed Policy cleanly bundles **two different AWS services** in separate Statements—keeping S3 tightly scoped to our lab bucket while allowing read-only EC2 region discovery:

```bash
cat <<EOF > app-shared-s3-read-policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowLabBucketObjectRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    },
    {
      "Sid": "AllowEC2DescribeRegions",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions"
      ],
      "Resource": "*"
    }
  ]
}
EOF

aws iam create-policy \
  --policy-name "${POLICY_NAME}" \
  --policy-document file://app-shared-s3-read-policy.json \
  --description "Least-privilege S3 lab bucket read + EC2 describe regions" \
  --profile "${ADMIN_PROFILE}"

# Attach ONLY to AppBackendRole (leave QARole with ZERO identity permissions)
aws iam attach-role-policy \
  --role-name "${BACKEND_ROLE}" \
  --policy-arn "${POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"

sleep 10
```

Now run the side-by-side test for both roles (plus an EC2 check on `AppBackendRole`):

```bash
echo "=== Round 2: AppBackendRole (S3) ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role && cat downloaded-backend.txt

echo "=== Round 2: AppBackendRole (EC2 from the SAME Managed Policy) ==="
aws ec2 describe-regions --region "${REGION}" --query 'Regions[0].RegionName' --profile backend-role

echo "=== Round 2: QARole (S3) ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role
```

**Expected Output:**
* **`AppBackendRole` (S3):** **SUCCEEDS** → prints `prod-db-endpoint=orders-db.internal`.
* **`AppBackendRole` (EC2):** **SUCCEEDS** → prints a region name (e.g., `"eu-north-1"`), proving one Managed Policy handles multiple services.
* **`QARole` (S3):** **`AccessDenied`** (`IMPLICIT DENY` — zero permissions attached).

---

### Round 3 (The Plot Twist): One Resource-Based Policy Flips BOTH Roles at Once!

Keep `AppBackendRole` holding its Identity `Allow`, and keep `QARole` with **zero** Identity permissions.

Now attach **one S3 Bucket Policy** (**Template B — requires `Principal`**) directly to the bucket with two opposing statements:
1. **`DenyBackendRoleRead`**: Explicitly **Denies** `AppBackendRole`.
2. **`AllowQARoleRead`**: Explicitly **Allows** `QARole`.

```bash
cat <<EOF > bucket-flip-policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyBackendRoleRead",
      "Effect": "Deny",
      "Principal": {
        "AWS": "${BACKEND_ROLE_ARN}"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    },
    {
      "Sid": "AllowQARoleRead",
      "Effect": "Allow",
      "Principal": {
        "AWS": "${QA_ROLE_ARN}"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "${BUCKET}" \
  --policy file://bucket-flip-policy.json \
  --profile "${ADMIN_PROFILE}"

sleep 5
```

Re-run the **exact same** `s3api get-object` commands side by side:

```bash
echo "=== Round 3: AppBackendRole (Has Identity Allow, Hit by Resource Deny) ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role

echo "=== Round 3: QARole (Zero Identity Policy, Granted by Resource Allow) ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role && cat downloaded-qa.txt
```

**Expected Output — Complete Outcome Flip:**
* **`AppBackendRole` → `EXPLICIT DENY`!**
  ```text
  An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::123456789012:assumed-role/AppBackendRole/... is not authorized to perform: s3:GetObject on resource: "arn:aws:s3:::ep03-policy-lab-123456789012/secret.txt" with an explicit deny in a resource-based policy
  ```
  Even though `AppBackendRole` still holds `AppSharedS3ReadPolicy` (`Allow`), the S3 Bucket Policy's **Explicit Deny overrides every Allow**.
* **`QARole` → `ALLOW`!**
  ```text
  prod-db-endpoint=orders-db.internal
  ```
  Even though `QARole` has **zero** Identity-based permissions attached, it reads `secret.txt` immediately—proving **same-account Union (OR logic)** between Identity and Resource policies!

---

### Round 4: Production Pattern — Reusing One Managed Policy Across Both Roles

In day-to-day production, managing per-role `Allow` rules inside dozens of S3 Bucket Policies becomes hard to audit. Let's switch back to the clean production default: remove the Bucket Policy and attach our **exact same `AppSharedS3ReadPolicy`** to `QARole` as well:

```bash
aws s3api delete-bucket-policy \
  --bucket "${BUCKET}" \
  --profile "${ADMIN_PROFILE}"

aws iam attach-role-policy \
  --role-name "${QA_ROLE}" \
  --policy-arn "${POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"

sleep 10

echo "=== Round 4: AppBackendRole ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role && cat downloaded-backend.txt

echo "=== Round 4: QARole ==="
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role && cat downloaded-qa.txt
```

**Expected Output:** **Both `AppBackendRole` and `QARole` SUCCEED.** One Customer Managed Policy now governs both roles centrally—edit that single policy later, and both roles update together.

---

### Round 5 (Bonus): 1-Second Production Rollback (Broken `v2` → Instant Rollback to `v1`)

With both `AppBackendRole` and `QARole` actively sharing `AppSharedS3ReadPolicy`, let's verify Customer Managed Policy versioning in 60 seconds: intentionally break production with `v2`, confirm both roles lose S3 access simultaneously, then roll back to `v1` in one command. *(Remember: a Customer Managed Policy stores up to **5 saved versions** and never auto-overwrites.)*

**1. Simulate a bad policy edit — publish `v2` (dropping `s3:GetObject`) as the new default:**

```bash
cat <<'EOF' > app-shared-broken-v2.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowEC2DescribeRegionsOnly",
      "Effect": "Allow",
      "Action": ["ec2:DescribeRegions"],
      "Resource": "*"
    }
  ]
}
EOF

aws iam create-policy-version \
  --policy-arn "${POLICY_ARN}" \
  --policy-document file://app-shared-broken-v2.json \
  --set-as-default \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Verify "edit once, affect all attached Roles": both Roles immediately lose S3 access
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role
```

**Expected Output:** **Both `AppBackendRole` and `QARole` fail with `AccessDenied`**—proving a single Managed Policy update propagates across every attached Role.

**2. Inspect saved policy versions:**

```bash
aws iam list-policy-versions \
  --policy-arn "${POLICY_ARN}" \
  --profile "${ADMIN_PROFILE}"
```

**Expected Output:** Lists **`v2`** (`"IsDefaultVersion": true`) alongside **`v1`** (`"IsDefaultVersion": false`, safely preserved in version history).

**3. Roll back to `v1` in 1 command (no `AssumeRole` refresh, no Role edits needed):**

```bash
aws iam set-default-policy-version \
  --policy-arn "${POLICY_ARN}" \
  --version-id v1 \
  --profile "${ADMIN_PROFILE}"

sleep 10

# Re-test: both Roles recover immediately
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-backend.txt --profile backend-role && cat downloaded-backend.txt
aws s3api get-object --bucket "${BUCKET}" --key secret.txt downloaded-qa.txt --profile qa-role && cat downloaded-qa.txt
```

**Expected Output:** Both `AppBackendRole` and `QARole` immediately print `prod-db-endpoint=orders-db.internal` again.

---

## 6. Pro Troubleshooting: Debugging `AccessDenied` in 5 Seconds

In real accounts with dozens of Identity Policies, Trust Policies, Bucket Policies, and SCPs, never guess which side blocked you. When an AWS CLI error prints an **`authorization id`** at the end (for example, `...authorization id: 7low8tpxp15g3d1wim2t53sn8`), inspect the exact evaluation snapshot with **IAM Access Troubleshooter**:

```bash
# Match --region to the region in the error URL (IAM / global STS uses us-east-1)
aws iam-toolbox get-request-authorization-details \
  --region us-east-1 \
  --authorization-id <PASTE_AUTHORIZATION_ID> \
  --profile "${ADMIN_PROFILE}"
```

### The 2-Way Reading Rule (Top-Down vs. Bottom-Up)

The JSON output splits cleanly into two halves:
* **Top half (`evaluations`):** The scoreboard—shows `evaluatedEffect` (`EXPLICIT_DENY` or `IMPLICIT_DENY`) and every policy that matched (`matchedPolicies`).
* **Bottom half (`policies`):** The directory—maps each `uri` (like `inline:77d41196...`) to its type (`IDENTITY_BASED_POLICY`, `RESOURCE_BASED_POLICY`, `SERVICE_CONTROL_POLICY`, `RESOURCE_CONTROL_POLICY`).

| If `evaluatedEffect` is... | Reading Direction | How to Pinpoint the Culprit |
| :--- | :--- | :--- |
| **`EXPLICIT_DENY`** | **Top-Down** | Find the statement marked `"evaluatedEffect": "DENY"` inside `matchedPolicies` at the top, grab its `uri` and `sid`, and look up which policy it is in `policies` below. |
| **`IMPLICIT_DENY`** | **Bottom-Up** | Check each required policy category in `policies` at the bottom (e.g., `IDENTITY_BASED_POLICY` vs. `RESOURCE_BASED_POLICY`) and verify whether it appears with an `ALLOW` in `matchedPolicies` above. Whichever required category is missing completely is the side that failed to match. |

**Real Example (Catching a Broken Trust Policy via Bottom-Up Check):**

```json
{
  "evaluations": [
    {
      "action": "sts:AssumeRole",
      "evaluatedEffect": "IMPLICIT_DENY",
      "matchedPolicies": [
        {
          "uri": "inline:77d41196029288f7",
          "matchedStatements": [
            { "sid": "AllowAssumeAppBackendRole", "evaluatedEffect": "ALLOW" }
          ]
        }
      ]
    }
  ],
  "policies": [
    {
      "type": "IDENTITY_BASED_POLICY",
      "uri": "inline:77d41196029288f7"
    },
    {
      "type": "RESOURCE_BASED_POLICY",
      "uri": "inline:12e74316d91c66dc",
      "attachedTo": [{ "arn": "arn:aws:iam::123456789012:role/AppBackendRole" }]
    }
  ]
}
```

* `inline:77d41196029288f7` (`IDENTITY_BASED_POLICY`) appears in `matchedPolicies` with `ALLOW` → Group policy passed.
* `inline:12e74316d91c66dc` (`RESOURCE_BASED_POLICY` on `AppBackendRole`) is **missing** from `matchedPolicies` → the Role's **Trust Policy** failed to match. Case closed in 5 seconds.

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

| Production Use Case | Recommended Policy | Why? |
| :--- | :--- | :--- |
| **Day-to-day team & app permissions** *(90% of rules)* | **Customer Managed Policy** *(Identity-based, on Roles)* | Centralized inside IAM, reusable across multiple Roles, versioned, easy to audit. |
| **Resource-level security guardrails** *(e.g., HTTPS-only, block unencrypted uploads)* | **Resource-based Policy** *(Explicit Deny on S3/KMS)* | Protects the bucket regardless of how many Roles exist or how broad their IAM permissions are. |
| **Direct cross-account data sharing** *(S3, SQS, SNS, KMS)* | **Both** *(Identity + Resource Policy)* | Avoids `sts:AssumeRole` when Account A's workload just needs one shared bucket in Account B. |
| **AWS services pushing logs/events** *(CloudTrail, ALB logs, S3 → Lambda)* | **Resource-based Policy** | Grants an AWS service principal (e.g., `cloudtrail.amazonaws.com`) permission to write to your resource. |

### Classic Production Snippet: Enforcing HTTPS-Only with Resource-Based Explicit Deny

A textbook reason to keep an **Explicit Deny** directly on an S3 Bucket Policy is blocking unencrypted HTTP traffic for *everyone* (including admins):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ep03-policy-lab-123456789012",
        "arn:aws:s3:::ep03-policy-lab-123456789012/*"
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

## 8. Lab Cleanup

Tear down all EP03 resources in reverse dependency order (remember: a Customer Managed Policy must be detached from **both** roles before `delete-policy` succeeds):

```bash
# 1. Remove S3 bucket policy (if present), test object, and test bucket
aws s3api delete-bucket-policy --bucket "${BUCKET}" --profile "${ADMIN_PROFILE}" 2>/dev/null || true
aws s3 rm "s3://${BUCKET}/secret.txt" --profile "${ADMIN_PROFILE}"
aws s3 rb "s3://${BUCKET}" --profile "${ADMIN_PROFILE}"

# 2. Detach Customer Managed Policy from BOTH roles, remove non-default v2 (if created in Round 5), then delete the policy
aws iam detach-role-policy --role-name "${BACKEND_ROLE}" --policy-arn "${POLICY_ARN}" --profile "${ADMIN_PROFILE}"
aws iam detach-role-policy --role-name "${QA_ROLE}" --policy-arn "${POLICY_ARN}" --profile "${ADMIN_PROFILE}"
aws iam delete-policy-version --policy-arn "${POLICY_ARN}" --version-id v2 --profile "${ADMIN_PROFILE}" 2>/dev/null || true
aws iam delete-policy --policy-arn "${POLICY_ARN}" --profile "${ADMIN_PROFILE}"

# 3. Clean up QATeam and QARole created in EP03
aws iam remove-user-from-group --group-name QATeam --user-name dev-test --profile "${ADMIN_PROFILE}"
aws iam delete-group-policy --group-name QATeam --policy-name AllowAssumeQARole --profile "${ADMIN_PROFILE}"
aws iam delete-group --group-name QATeam --profile "${ADMIN_PROFILE}"
aws iam delete-role --role-name "${QA_ROLE}" --profile "${ADMIN_PROFILE}"

# 4. Remove local temporary files
rm -f qa-trust-policy.json qa-assume-policy.json app-shared-s3-read-policy.json \
      app-shared-broken-v2.json bucket-flip-policy.json secret.txt downloaded-backend.txt downloaded-qa.txt
```

*(This leaves your EP02 `AppBackendRole`, `BackendTeam`, and `dev-test` intact; remove `[profile qa-role]` from `~/.aws/config` once you finish the lab.)*

---

## 9. Summary for Certification Exams

1. **Two JSON Templates Rule Them All:** Identity-side policies (Permissions Policy, SCP, Permissions Boundary, Session Policy) omit `Principal`; Resource-side policies (S3 Bucket Policy, Role Trust Policy, KMS, RCP) require `Principal`.
2. **IAM Groups vs. Managed Policies:** IAM Groups bundle **IAM Users only** (never Roles, never nested Groups). **Customer Managed Policies** bundle reusable, multi-service permissions and attach directly to Roles.
3. **Explicit Deny Always Wins:** Precedence is strictly **Explicit Deny > Explicit Allow > Implicit Deny** across every policy layer.
4. **Same-Account Union (OR) vs. Cross-Account Intersection (AND):** Inside one account, an `Allow` in *either* the Identity Policy or Resource Policy grants access (proven by `QARole` in Round 3). Across accounts, **both** sides must explicitly allow the call.
5. **5-Second `AccessDenied` Triage:** Run `aws iam-toolbox get-request-authorization-details`—read **top-down** for `EXPLICIT_DENY`, and **bottom-up** (by required policy category) for `IMPLICIT_DENY`.

---
title: "AWS IAM EP02 | AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, and Session Revocation"
date: 2026-12-18T03:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "STS", "MFA", "IAM Groups", "Session Revocation", "Cloud Security", "Architecture"]
aliases: ["/aws/iam/aws-iam-assume-role-root-vs-user-deep-dive/", "/posts/aws-iam-assume-role-root-vs-user-deep-dive/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Episode 2 of the AWS IAM series: comparing ':root' vs ':user/name' in Trust Policies, Double-Lock AND logic, scaling access with IAM Groups, hardening ':root' with Condition guardrails, why removing a user doesn't kill active STS sessions, revoking sessions with aws:TokenIssueTime, plus a complete 10-step MFA-protected AdminRole hardening lab."
---

## Official Documentation & Series Links
* **Previous Episode:** [AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/)
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS IAM User Guide: IAM Role Trust Policies and Concepts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html)
* [AWS IAM JSON Policy Elements: Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
* [AWS STS API Reference: AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)
* [AWS IAM User Guide: Revoking IAM Role Temporary Security Credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)

---

## 1. The Core Mystery That Trips Up Senior Engineers

In [EP01](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/), we built `dev-test` and `AppBackendRole` and watched `sts:AssumeRole` mint three temporary `ASIA...` credentials. If you tried that lab yourself, you may have noticed something strange:

> **The Scenario:**  
> You create `AppBackendRole` with a Trust Policy pointing directly to an IAM user:  
> `"Principal": { "AWS": "arn:aws:iam::123456789012:user/dev-test" }`  
> `dev-test` runs `aws sts assume-role`. It **succeeds immediately**, even though `dev-test` has **zero permissions attached to the user account**!  
> 
> Later, you switch the Trust Policy to the account-delegation pattern:  
> `"Principal": { "AWS": "arn:aws:iam::123456789012:root" }`  
> `dev-test` runs the exact same command, and it fails with:  
> **`An error occurred (AccessDenied)`**!

Why did it work without any identity policies the first time? Why did changing the principal to `:root` break access? And why do production security benchmarks strongly favor `:root` (typically paired with `Condition` guardrails) over hardcoding individual usernames?

Let's trace the AWS policy evaluation engine, compare both approaches in real enterprise environments, and walk through an end-to-end lab — including the offboarding trap that catches even experienced cloud engineers.

---

## 2. The Anatomy of an IAM Role

An IAM Role is an identity with temporary credentials, governed by **two separate policies**:

```text
+------------------------------------------------------------------------------+
|                                 IAM ROLE                                     |
|                                                                              |
|  1. Trust Policy (Resource-Based)        2. Permissions Policy (Identity)    |
|     "Who can wear this role?"               "What can this role do?"         |
|     Governs: sts:AssumeRole                 Governs: S3, DynamoDB, EC2...    |
|     (or AssumeRoleWithSAML /                                                 |
|      AssumeRoleWithWebIdentity)                                              |
+------------------------------------------------------------------------------+
```

1. **The Trust Policy (Resource-Based Policy)**: Attached directly to the role. It defines which principals (AWS accounts, IAM users/roles, AWS services, or federated identity providers) are permitted to assume it via `sts:AssumeRole` (or `sts:AssumeRoleWithSAML` / `sts:AssumeRoleWithWebIdentity` in federated setups).
2. **The Permissions Policy (Identity-Based Policy)**: Attached to the role. It grants the actual AWS permissions (e.g., `s3:GetObject`) once assumed.

The design choice comes down to **how you write the `"Principal"` element** in the Trust Policy.

---

## 3. The Two Approaches

### Pattern A: Direct User in Trust Policy (The Hardcoded Approach)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustSpecificUserOnly",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:user/dev-test"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

### Pattern B: Account Root Delegation in Trust Policy (The Enterprise Standard)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustAccountRootDelegation",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:root"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

> **Note on `:root`**: In IAM policies, specifying `"arn:aws:iam::123456789012:root"` does **not** mean "grant access only to the email/password Root User." It represents the **entire AWS Account boundary** — delegating access control to the account's IAM administrators. (Technically, it also encompasses the Account Root User, but it **never** automatically allows regular IAM users to assume the role without an explicit identity-based policy.)

---

## 4. Deep Dive: The AWS Policy Evaluation Engine

Why did Pattern A work without an identity policy, while Pattern B threw `AccessDenied`?

The answer is in the official [AWS Policy Evaluation Logic: Evaluating identity-based policies with resource-based policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-rdp):

### Same-Account Resource Policies: The Conditional "OR" Rule

For a **same-account** request where **no explicit `Deny`** applies and **no guardrail blocks the call** (Organizations SCP, Resource Control Policy / RCP, Permissions Boundary, or Session Policy), AWS evaluates identity-based policies and direct resource-based policies using **OR logic**:

$$\text{Request Allowed} = (\text{Identity Policy Allows}) \lor (\text{Direct Resource Policy Allows})$$

> **Two Critical Exceptions Where `OR` Does NOT Apply:**
> 1. **`:root` Account Delegation**: Trusting `arn:aws:iam::123456789012:root` delegates authority to the account rather than directly authorizing a specific IAM user, so AWS requires an Identity Policy (`AND` / Double-Lock).
> 2. **Cross-Account Requests**: Whenever the caller and the role are in different AWS accounts, **both** the caller's Identity Policy and the role's Trust Policy must allow the action (`AND`), even if the Trust Policy names the user directly.

```text
                dev-test calls sts:AssumeRole
                              │
                              ▼
               [ Explicit Deny / SCP / Boundary? ]
                      /                 \
                    YES                  NO
                    /                     \
            [ ACCESS DENIED ]    [ What does Trust Policy allow? ]
                                   /            |              \
                         Direct user ARN     :root         Neither / Other
                                 /              |                \
                    [ ALLOWED via OR ]  [ Identity Policy    [ ACCESS DENIED ]
                    (no user policy)      allows sts?]      (cannot bypass
                                           /       \         missing trust)
                                         YES        NO
                                         /           \
                            [ ALLOWED: Double-Lock ]  [ ACCESS DENIED ]
```

* **Under Pattern A (`:user/dev-test`)**:  
  The Trust Policy is a resource-based policy that directly names `dev-test` in the same account. Provided no explicit `Deny` or guardrail blocks it, the resource policy alone authorizes the call — `dev-test` needs **no identity policy**.
* **Under Pattern B (`:root`)**:  
  The Trust Policy specifies `:root`. It does **not** directly authorize `dev-test`; it delegates the decision to Account `123456789012`. AWS therefore checks `dev-test`'s identity policies (attached directly or via an IAM Group). With none present, the request hits **Implicit Deny**.
* **If the Trust Policy trusts neither `dev-test` nor `:root`** (for example, it is empty or only trusts a different account):  
  Even if `dev-test` has `AdministratorAccess` or an explicit `sts:AssumeRole` identity policy, the call is **immediately denied** — an identity policy alone can never bypass a missing trust relationship.

This is why Pattern B enforces the **Double-Lock**:
* **Lock 1 (Role side)**: Trust Policy delegates to `:root` (ideally narrowed with `Condition` guardrails).
* **Lock 2 (Identity side)**: Administrator grants `sts:AssumeRole` on the target role ARN to the user or IAM Group.

---

## 5. Why Pattern A Is an Anti-Pattern in Production

If Pattern A works in a single step, why do production teams avoid hardcoding usernames in Trust Policies?

| Dimension | Pattern A: Hardcoded User (`:user/dev-test`) | Pattern B: Account Root (`:root`) |
| :--- | :--- | :--- |
| **Delegation Architecture** | Resource-centric (Role enumerates callers) | Identity-centric (IAM Admin controls access) |
| **AWS Evaluation Logic** | Same-account **OR** logic | Enforced **AND** logic (Double-Lock) |
| **2,048-Character Size Limit** | **Fails at scale** (max ~15–20 user ARNs) | **Stays compact** (1 Principal ARN; watch `Condition` growth) |
| **Employee Offboarding** | **High Risk**: Must edit every role's trust policy | **Centralized**: Remove from group/delete user to block new `AssumeRole` calls (+ revoke active sessions if immediate cutoff is needed) |
| **Deleted-Principal Trap** | **Breaks on recreate**: ARN turns into `AIDA...`/`AROA...` unique ID | **Immune**: Role never hardcodes user/role unique IDs |
| **IAM Group Support** | **Impossible** (Groups cannot be Principals) | **Full Support** (Attach `sts:AssumeRole` to an IAM Group) |
| **Infrastructure as Code** | High churn (constantly editing role templates) | Low churn (updated mainly for guardrails or session duration) |

---

## 6. The Four Enterprise Realities (Plus Production Guardrails)

### Reality 1: The 2,048-Character Hard Limit

In AWS IAM, role trust policies have a hard document size limit of **2,048 characters** (excluding whitespace such as spaces and newlines).

A typical enterprise user ARN:
```text
arn:aws:iam::123456789012:user/engineering-backend-alice
```
That single ARN is **56 characters**. Once you add 15 to 20 engineers into a Trust Policy alongside JSON boilerplate, `aws iam update-assume-role-policy` fails:
```text
LimitExceededException: Cannot exceed quota for PolicySize: 2048
```
With Pattern B, `arn:aws:iam::123456789012:root` is **30 characters** regardless of whether 5 or 50,000 engineers access the role. *(Note: if you pile dozens of ARNs into a `Condition` block, the policy can still approach 2,048 characters — keep conditions concise using wildcards, tags, or Org IDs.)*

---

### Reality 2: IAM Groups CANNOT Be Principals

You cannot write this in AWS:
```json
"Principal": {
  "AWS": "arn:aws:iam::123456789012:group/BackendTeam"
}
```
> **AWS Constraint**: AWS IAM rejects this with `MalformedPolicyDocumentException`. IAM Groups cannot be used in the `Principal` element of any resource-based policy.

* With Pattern A, because you cannot name a group in the Trust Policy, you are forced to list individual users.
* With Pattern B, you leave `:root` on the role and attach the identity policy to the `BackendTeam` IAM Group:
  ```json
  {
    "Effect": "Allow",
    "Action": "sts:AssumeRole",
    "Resource": "arn:aws:iam::123456789012:role/AppBackendRole"
  }
  ```
  Adding a developer to `BackendTeam` grants role assumption without touching `AppBackendRole`.

---

### Reality 3: Offboarding, Zombie Access, and Active STS Sessions

Imagine an enterprise with 50 microservices and 50 corresponding IAM roles.

When `dev-test` leaves the company:
* **With Pattern A**: Security must find and edit the Trust Policy on all 50 roles. Missing even one leaves **Zombie Access**.
* **With Pattern B**: Security removes `dev-test` from `BackendTeam` (or deletes the user). That **blocks any new `sts:AssumeRole` calls** across all 50 roles (subject only to brief IAM propagation delay).

> **Critical Reality Check — Offboarding Is NOT Truly Instant Without Session Revocation:**  
> Removing a user from an IAM Group — or even deleting the IAM user — **does not invalidate `ASIA...` temporary credentials that were already issued**. Those STS tokens remain valid until their `Expiration` time (default **1 hour**, configurable up to **12 hours**).
>
> To cut off in-flight sessions immediately, you must **Revoke Active Sessions** on the role by attaching an inline explicit `Deny` policy conditioned on `aws:TokenIssueTime`. Note the blast radius: revoking sessions on `AppBackendRole` invalidates **every older session on that role (including `dev-bob`'s)** — the difference is that `dev-bob` is still in `BackendTeam` and can immediately call `sts:AssumeRole` to get a fresh session, while `dev-test` cannot. We prove this live in Step 7 below.

---

### Reality 4: The Deleted-Principal `AIDA...` / `AROA...` Trap

What if someone asks: *"I only have one service user, so I'll never hit 2,048 characters and I don't need an IAM Group — why not hardcode Pattern A?"*

Because AWS internally binds direct IAM user/role Principals in Trust Policies to their **unique ID**, not just their friendly name:
* If `arn:aws:iam::123456789012:user/dev-test` is deleted, AWS converts the Principal in the Trust Policy to its orphaned unique ID (`AIDA...` for IAM users, `AROA...` for IAM roles).
* Even if you immediately recreate a brand-new user with the **exact same name** `dev-test`, it receives a **new** `AIDA...` ID and will be **denied** until someone manually updates the Trust Policy.

Delegating to `:root` completely avoids this silent breakage.

---

### Hardening `:root` in Production with `Condition` Guardrails

Using bare `:root` has one trade-off: if anyone in your account has an overly permissive identity policy like `"Action": "sts:AssumeRole", "Resource": "*"`, they can assume the role. In production, teams pair `:root` with `Condition` keys to narrow who can assume the role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustAccountWithGuardrails",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "ArnLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::123456789012:user/dev-*",
            "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/*"
          ]
        },
        "Bool": {
          "aws:MultiFactorAuthPresent": "true"
        }
      }
    }
  ]
}
```
Other common production `Condition` keys include `aws:PrincipalOrgID` (restrict to your AWS Organization) and `sts:ExternalId` (prevent confused-deputy attacks for cross-account third-party roles).

---

## 7. Step-by-Step Hands-On Reproduction (Sanitized)

Continuing with `dev-test` and `AppBackendRole` from [EP01](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/), here is how to reproduce every concept — including the active-session revocation finale — in an AWS sandbox. Replace `123456789012` with your own AWS Account ID.

### Step 1: Create an Unprivileged User (`dev-test`)

```bash
aws iam create-user --user-name dev-test
aws iam create-access-key --user-name dev-test
```
Configure `[dev-test]` in your AWS CLI (`aws configure --profile dev-test`).

---

### Step 2: Test Pattern A (Direct User Anti-Pattern)

1. Create `trust-direct-user.json`:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:user/dev-test"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

2. Create the role:
```bash
aws iam create-role \
  --role-name AppBackendRole \
  --assume-role-policy-document file://trust-direct-user.json
```

3. Call `AssumeRole` as `dev-test`:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev \
  --profile dev-test
```
👉 **Result**: **SUCCESS!** `dev-test` assumes the role via same-account **OR** logic without having any identity policies attached.

---

### Step 3: Switch to Pattern B (`:root` Delegation)

1. Create `trust-account-root.json`:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:root"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

2. Update the role's Trust Policy and verify it:
```bash
aws iam update-assume-role-policy \
  --role-name AppBackendRole \
  --policy-document file://trust-account-root.json

# Verify the Trust Policy (AssumeRolePolicyDocument) now delegates to :root
aws iam get-role \
  --role-name AppBackendRole \
  --query 'Role.AssumeRolePolicyDocument'
```

3. Call `AssumeRole` again as `dev-test`:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev \
  --profile dev-test
```
👉 **Result**: **`AccessDenied`!**
```text
An error occurred (AccessDenied) when calling the AssumeRole operation:
User: arn:aws:iam::123456789012:user/dev-test is not authorized to perform:
sts:AssumeRole on resource: arn:aws:iam::123456789012:role/AppBackendRole
because no identity-based policy allows the sts:AssumeRole action
```
Look at that trailing clause — `because no identity-based policy allows the sts:AssumeRole action`. That is direct proof from the AWS policy engine that `:root` switched evaluation to **Double-Lock (`AND`)**.

---

### Step 4: The Admin's Extra Action (Lock 2)

To satisfy Lock 2, attach an identity policy to `dev-test`:

1. Create `user-assume-policy.json`:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAssumeAppBackendRole",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::123456789012:role/AppBackendRole"
    }
  ]
}
```
*(Notice there is no `"Principal"` element — identity policies implicitly apply to whichever user, group, or role they are attached to.)*

2. Attach it to `dev-test`:
```bash
aws iam put-user-policy \
  --user-name dev-test \
  --policy-name AllowAssumeAppBackendRole \
  --policy-document file://user-assume-policy.json
```

3. Call `AssumeRole` as `dev-test` once more:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev \
  --profile dev-test
```
👉 **Result**: **SUCCESS!**
```json
{
    "Credentials": {
        "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "SessionToken": "IQoJb3JpZ2luX2VjE...",
        "Expiration": "2026-12-18T04:00:00Z"
    },
    "AssumedRoleUser": {
        "AssumedRoleId": "AROA1234567890EXAMPLE:test-dev",
        "Arn": "arn:aws:sts::123456789012:assumed-role/AppBackendRole/test-dev"
    }
}
```

---

### Step 5: Attach Resource Permissions to the Role (S3 Example)

Passing `sts:AssumeRole` only gets you through the gate — `AppBackendRole` currently has a **Trust Policy** (`:root`) but **no Permissions Policy**, so even after assuming the role, you cannot access S3.

Remember the separation of responsibilities:
* **IAM User / IAM Group**: Holds **only** `sts:AssumeRole` (the key to enter the gate).
* **IAM Role (`AppBackendRole`)**: Holds **both** the Trust Policy (`:root`) and the actual AWS resource permissions.

1. Attach `AmazonS3ReadOnlyAccess` to `AppBackendRole`:
```bash
aws iam attach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
```
> **Security Note**: `AmazonS3ReadOnlyAccess` grants read-only access to **every S3 bucket in the account**. It is convenient for a sandbox demo, but in production you should scope permissions down to specific bucket and prefix ARNs.

2. Verify `dev-test` **cannot** access S3 directly using permanent user keys:
```bash
aws s3 ls --profile dev-test
```
👉 **Result**: **`AccessDenied`** — `dev-test` has zero S3 permissions on the user account.

3. Export the temporary `ASIA...` STS credentials returned in Step 4 and verify S3 access works **through the assumed role**:
```bash
# If AWS_PROFILE is set in your shell, unset it first to avoid confusion
unset AWS_PROFILE

export AWS_ACCESS_KEY_ID="ASIAIOSFODNN7EXAMPLE"
export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
export AWS_SESSION_TOKEN="IQoJb3JpZ2luX2VjE..."

aws sts get-caller-identity
aws s3 ls
```
👉 **Result**: **SUCCESS!** `get-caller-identity` shows `arn:aws:sts::123456789012:assumed-role/AppBackendRole/test-dev`, and `aws s3 ls` lists your buckets using the role's `AmazonS3ReadOnlyAccess` permission.

*(Clear the temporary shell variables before continuing: `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.)*

---

### Step 6: Scale with an IAM Group (`BackendTeam`) Instead of Per-User Policies

Attaching `AllowAssumeAppBackendRole` directly to `dev-test` does not scale across a team. Move that single policy onto an **IAM Group**:

```text
  [dev-test (AKIA... keys)] ──┐
                               ├──▶ [Group: BackendTeam] ──(sts:AssumeRole)──▶ [Role: AppBackendRole]
  [dev-bob  (AKIA... keys)] ──┘      (holds AllowAssumeAppBackendRole)         ├─ Trust: :root
                                                                               └─ Perms: AmazonS3ReadOnlyAccess
```

> **Key Distinction**: An IAM Group has **no credentials/keys** of its own and cannot call `sts:AssumeRole` by itself. Each user (`dev-test`, `dev-bob`) inherits the `sts:AssumeRole` policy from the group and calls STS with their **own** user keys to receive their **own** temporary `ASIA...` session credentials.

1. Create `BackendTeam` and attach `AllowAssumeAppBackendRole` (the same `user-assume-policy.json` from Step 4) to the **Group**:
```bash
aws iam create-group --group-name BackendTeam

aws iam put-group-policy \
  --group-name BackendTeam \
  --policy-name AllowAssumeAppBackendRole \
  --policy-document file://user-assume-policy.json
```

2. Remove the direct inline policy from `dev-test` so access relies exclusively on group membership:
```bash
aws iam delete-user-policy \
  --user-name dev-test \
  --policy-name AllowAssumeAppBackendRole
```

3. Create a second unprivileged user `dev-bob` (with his own `AKIA...` access keys and **zero** attached policies), then add both users to `BackendTeam`:
```bash
aws iam create-user --user-name dev-bob
aws iam create-access-key --user-name dev-bob
# Configure [dev-bob] with: aws configure --profile dev-bob

aws iam add-user-to-group --group-name BackendTeam --user-name dev-test
aws iam add-user-to-group --group-name BackendTeam --user-name dev-bob
```

4. Test **both** `dev-test` and `dev-bob` — and **save `dev-test`'s `ASIA...` credentials** for the Step 7 plot twist:
```bash
# Test dev-test (direct inline policy was deleted in Step 6.2; succeeds via BackendTeam!)
# Save the returned ASIA... Credentials JSON for Step 7!
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev-before-offboard \
  --profile dev-test

# Test dev-bob: direct S3 access still fails
aws s3 ls --profile dev-bob
# 👉 Result: AccessDenied

# Assuming AppBackendRole succeeds via BackendTeam group membership!
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-bob \
  --profile dev-bob
```
👉 **Result**: **SUCCESS for both `dev-test` and `dev-bob`!** Both receive temporary `ASIA...` credentials for `AppBackendRole` and inherit `AmazonS3ReadOnlyAccess` — without touching `AppBackendRole`.

---

### Step 7: The Offboarding Plot Twist — Removing from the Group vs. Revoking Active Sessions

Now suppose `dev-test` leaves the team. First, remove `dev-test` from `BackendTeam` (zero changes to `AppBackendRole`):

```bash
aws iam remove-user-from-group \
  --group-name BackendTeam \
  --user-name dev-test
```

#### 7.1 Verify New `sts:AssumeRole` Calls Are Blocked
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev-after-offboard \
  --profile dev-test
```
👉 **Result for `dev-test`**: **`AccessDenied`** immediately!

```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-bob-check \
  --profile dev-bob
```
👉 **Result for `dev-bob`**: Still **SUCCESS!**

#### 7.2 The Plot Twist: Already-Issued `ASIA...` Credentials Still Work!
Now export the **cached `ASIA...` credentials** that `dev-test` obtained in Step 6.4 *before* being removed from `BackendTeam`:

```bash
unset AWS_PROFILE
export AWS_ACCESS_KEY_ID="<DEV_TEST_CACHED_ASIA_KEY>"
export AWS_SECRET_ACCESS_KEY="<DEV_TEST_CACHED_SECRET>"
export AWS_SESSION_TOKEN="<DEV_TEST_CACHED_SESSION_TOKEN>"

aws s3 ls
```
👉 **Result**: **STILL SUCCEEDS!** Even though `dev-test` is no longer in `BackendTeam`, the already-minted STS session token remains valid until its `Expiration` timestamp (default 1 hour).

#### 7.3 True Bleeding-Stop: Revoke Active Sessions (`aws:TokenIssueTime`)
To immediately terminate all in-flight sessions on `AppBackendRole`, attach an inline explicit `Deny` policy conditioned on `aws:TokenIssueTime`.

* **Via AWS Console**: Go to **IAM → Roles → `AppBackendRole` → Revoke sessions → Revoke active sessions**.
* **Via AWS CLI** (exact equivalent of the Console button — run with your admin profile after unsetting the `ASIA...` env vars, or pass `--profile default`):

```bash
# Generate current UTC timestamp and write the RevokeOlderSessions inline policy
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

# Unset dev-test's temporary env vars so your admin credentials run put-role-policy
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

aws iam put-role-policy \
  --role-name AppBackendRole \
  --policy-name AWSRevokeOlderSessions \
  --policy-document file://revoke-older-sessions.json
```

#### 7.4 Re-Test `dev-test`'s Cached Session (and Compare with `dev-bob`)
Export `dev-test`'s cached `ASIA...` credentials again and run `aws s3 ls`:
```bash
export AWS_ACCESS_KEY_ID="<DEV_TEST_CACHED_ASIA_KEY>"
export AWS_SECRET_ACCESS_KEY="<DEV_TEST_CACHED_SECRET>"
export AWS_SESSION_TOKEN="<DEV_TEST_CACHED_SESSION_TOKEN>"

aws s3 ls
```
👉 **Result**: **`AccessDenied`!** The explicit `Deny` on `aws:TokenIssueTime` immediately kills the in-flight session.

What about `dev-bob`? Any session `dev-bob` minted *before* `${CUTOFF_TIME}` is also invalidated — **but** because `dev-bob` is still in `BackendTeam`, he simply calls `aws sts assume-role --profile dev-bob` once to receive a fresh `ASIA...` session issued *after* `${CUTOFF_TIME}`, and his S3 access works immediately again. Meanwhile, `dev-test` cannot re-assume the role.

*(Clear the temporary shell variables before cleanup: `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.)*

---

### Step 8: Sandbox Cleanup

Tear down the lab resources in reverse dependency order. Note that you **must** delete the `AWSRevokeOlderSessions` inline policy on `AppBackendRole` before calling `delete-role`, otherwise AWS throws `DeleteConflictException`:

```bash
# 1. Clear any temporary STS environment variables
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

# 2. Remove remaining group membership, group policy, and group
aws iam remove-user-from-group --group-name BackendTeam --user-name dev-bob
aws iam delete-group-policy --group-name BackendTeam --policy-name AllowAssumeAppBackendRole
aws iam delete-group --group-name BackendTeam

# 3. Remove BOTH the inline revocation policy and the managed S3 policy before deleting the role
aws iam delete-role-policy \
  --role-name AppBackendRole \
  --policy-name AWSRevokeOlderSessions
aws iam detach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
aws iam delete-role --role-name AppBackendRole

# 4. Delete access keys (replace placeholders with each user's AKIA... key ID), then delete users
aws iam delete-access-key --user-name dev-test --access-key-id <DEV_TEST_ACCESS_KEY_ID>
aws iam delete-access-key --user-name dev-bob --access-key-id <DEV_BOB_ACCESS_KEY_ID>
aws iam delete-user --user-name dev-test
aws iam delete-user --user-name dev-bob
```

Finally, remove the temporary `[dev-test]` and `[dev-bob]` profiles from `~/.aws/credentials` and `~/.aws/config`, and delete the local lab JSON files (`trust-*.json`, `user-assume-policy.json`, `revoke-older-sessions.json`).

---

## 8. Bonus Hands-On Lab: Hardening an IAM Admin User with an MFA-Protected `AdminRole`

A common real-world application of `:root` + `Condition` guardrails is hardening a break-glass or sandbox `admin` IAM user so its long-lived `AKIA...` keys **hold zero direct AWS permissions** and can **only** assume an MFA-protected `AdminRole` to obtain short-lived `ASIA...` credentials.

Replace `123456789012` with your own AWS Account ID. Every command below is copy-and-run from top to bottom.

> **Note:** This runbook assumes a **new or unhardened `admin` user**. If you are re-running it on an already-hardened workstation, use a new role name and MFA device name (instead of `AdminRole` and `admin-phone`) and append `--profile admin-mfa` to the administrative `aws iam` commands.

### 8.1 Pre-Flight Checks

```bash
aws sts get-caller-identity
aws iam get-role --role-name AdminRole
aws iam list-mfa-devices --user-name admin
aws iam list-virtual-mfa-devices --assignment-status Unassigned
date -u
```

*Verify:* Your active identity has IAM permissions; on a fresh setup, `get-role` returns `NoSuchEntity`, `list-mfa-devices` returns `[]`, and `date -u` is within a few seconds of your phone's UTC clock.

*(If the `admin` user and access keys do not exist yet, create them with Root or an existing admin and add the keys to `~/.aws/credentials`; otherwise skip these two lines:)*

```bash
aws iam create-user --user-name admin
aws iam create-access-key --user-name admin
```

---

### 8.2 Create `AdminRole` with an MFA + PrincipalArn Trust Policy

The Trust Policy guards only the `sts:AssumeRole` entry point — it grants no S3/EC2 permissions. Here it locks down **both** `aws:MultiFactorAuthPresent: "true"` and `aws:PrincipalArn`, so only `user/admin` presenting a valid MFA code can mint temporary credentials:

```bash
cat > trust-policy.json <<'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowAdminUserWithMFA",
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::123456789012:root"
            },
            "Action": "sts:AssumeRole",
            "Condition": {
                "Bool": {
                    "aws:MultiFactorAuthPresent": "true"
                },
                "ArnEquals": {
                    "aws:PrincipalArn": "arn:aws:iam::123456789012:user/admin"
                }
            }
        }
    ]
}
EOF

aws iam create-role \
  --role-name AdminRole \
  --assume-role-policy-document file://trust-policy.json \
  --max-session-duration 3600 \
  --description "MFA-protected administrator role"
```

*(Default session duration is 1 hour / `3600` seconds, configurable up to 12 hours / `43200` seconds; set `14400` for 4 hours if you want fewer MFA prompts.)*

*Verify:*
```bash
aws iam get-role \
  --role-name AdminRole \
  --query 'Role.{Arn:Arn,MaxSession:MaxSessionDuration,TrustPolicy:AssumeRolePolicyDocument}'
```
The output shows `arn:aws:iam::123456789012:role/AdminRole` with the `AllowAdminUserWithMFA` dual-condition Trust Policy.

---

### 8.3 Attach `AdministratorAccess` to `AdminRole`

```bash
aws iam attach-role-policy \
  --role-name AdminRole \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

*Verify:*
```bash
aws iam list-attached-role-policies --role-name AdminRole
```
`AttachedPolicies` includes `AdministratorAccess`.

---

### 8.4 Attach Inline Policy `AllowAssumeAdminRole` to `user/admin`

```bash
cat > allow-assume-role.json <<'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowAssumeAdminRoleOnly",
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": "arn:aws:iam::123456789012:role/AdminRole"
        }
    ]
}
EOF

aws iam put-user-policy \
  --user-name admin \
  --policy-name AllowAssumeAdminRole \
  --policy-document file://allow-assume-role.json
```

*Verify:*
```bash
aws iam list-user-policies --user-name admin
aws iam get-user-policy --user-name admin --policy-name AllowAssumeAdminRole
```
`PolicyNames` shows `["AllowAssumeAdminRole"]`, allowing only `sts:AssumeRole` on `role/AdminRole`.

---

### 8.5 Create and Bind Virtual MFA Device `admin-phone`

> ⚠️ **WARNING: Plaintext MFA Seed Exposure Risk**  
> The command below writes the permanent Base32 TOTP seed in plaintext to `mfa-seed.txt`. Never expose its contents in screen recordings, screenshots, or Git commits, and securely delete the file immediately after binding.

```bash
umask 077

aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name admin-phone \
  --outfile mfa-seed.txt \
  --bootstrap-method Base32StringSeed

ls -la mfa-seed.txt
```

*Verify:* Outputs `arn:aws:iam::123456789012:mfa/admin-phone`, and `mfa-seed.txt` has permissions `-rw-------`.

Import the seed into your authenticator app (choose Option A or Option B):

* **Option A (Manual entry):**
```bash
cat mfa-seed.txt; echo
```
In your authenticator app, choose **Enter a setup key** and select **Time-based (TOTP)**.

* **Option B (Terminal QR code):**
```bash
sudo apt-get update && sudo apt-get install -y qrencode
printf 'otpauth://totp/AWS-123456789012:admin?secret=%s&issuer=AWS\n' \
  "$(tr -d '[:space:]' < mfa-seed.txt)" | qrencode -t ansiutf8
clear
```

Wait for **two consecutive 6-digit TOTP codes** (replace `CODE1` and `CODE2`), bind the MFA device, and shred the seed file:

```bash
aws iam enable-mfa-device \
  --user-name admin \
  --serial-number arn:aws:iam::123456789012:mfa/admin-phone \
  --authentication-code1 "CODE1" \
  --authentication-code2 "CODE2"

shred -u mfa-seed.txt 2>/dev/null || rm -f mfa-seed.txt
umask 022
```

*Verify:*
```bash
aws iam list-mfa-devices --user-name admin
ls -la mfa-seed.txt
```
`MFADevices` contains `arn:aws:iam::123456789012:mfa/admin-phone`, and `ls` reports `No such file or directory`.

---

### 8.6 Configure `[profile admin-mfa]` in `~/.aws/config`

This adds a new MFA role profile without modifying any existing SSO or `dev-test` profiles:

```bash
aws configure set source_profile default --profile admin-mfa
aws configure set role_arn arn:aws:iam::123456789012:role/AdminRole --profile admin-mfa
aws configure set mfa_serial arn:aws:iam::123456789012:mfa/admin-phone --profile admin-mfa

tail -n 10 ~/.aws/config
```

*(If you increased `--max-session-duration` to `14400` in Step 8.2, also run: `aws configure set duration_seconds 14400 --profile admin-mfa`.)*

*Verify:* The tail of `~/.aws/config` displays `[profile admin-mfa]` with `source_profile`, `role_arn`, and `mfa_serial`, leaving other profiles untouched.

---

### 8.7 Verify `admin-mfa` Before Removing Direct Permissions

```bash
aws sts get-caller-identity --profile admin-mfa
aws s3 ls --profile admin-mfa
env | grep -oE '^AWS_[A-Z_]+'
aws configure export-credentials --profile admin-mfa | grep Expiration
```

*Verify:*
1. The first command prompts for your 6-digit MFA code, exchanges it for temporary `ASIA...` credentials in the background, and prints `arn:aws:sts::123456789012:assumed-role/AdminRole/botocore-session-...`.
2. `aws s3 ls --profile admin-mfa` lists your buckets without prompting for MFA again (cached by AWS CLI).
3. `env` shows no conflicting `AWS_*` overrides.
4. `export-credentials` prints the session `Expiration`. *(If you see `AccessDenied` right after creating the policy, wait 10–60 seconds for IAM propagation and retry.)*

---

### 8.8 Detach `AdministratorAccess` from `user/admin` and Run 5 Acceptance Checks

Only run this **after Step 8.7 succeeds completely**:

```bash
aws iam detach-user-policy \
  --user-name admin \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile admin-mfa

rm -f trust-policy.json allow-assume-role.json
sleep 15
```

Run all 5 acceptance checks:

```bash
aws iam list-attached-user-policies --user-name admin --profile admin-mfa
aws iam list-user-policies --user-name admin --profile admin-mfa
aws iam list-groups-for-user --user-name admin --profile admin-mfa
aws s3 ls
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AdminRole \
  --role-session-name test-no-mfa
```

*Verify:* The first three commands return `[]`, `["AllowAssumeAdminRole"]`, and `[]`. Commands 4 and 5 both return **`AccessDenied`** (wait 30–60 seconds and re-test if command 4 still succeeds briefly due to IAM propagation).

---

### 8.9 (Optional) Make MFA `AdminRole` Your `default` Profile

To avoid typing `--profile admin-mfa` on every command, rename `[default]` in `~/.aws/credentials` to `[admin-base]` and wire `[default]` in `~/.aws/config` to assume `AdminRole` via MFA:

```bash
grep '^\[' ~/.aws/credentials
cp -p ~/.aws/credentials ~/.aws/credentials.bak
sed -i 's/^\[default\]/[admin-base]/' ~/.aws/credentials
grep '^\[' ~/.aws/credentials

aws configure set source_profile admin-base
aws configure set role_arn arn:aws:iam::123456789012:role/AdminRole
aws configure set mfa_serial arn:aws:iam::123456789012:mfa/admin-phone
aws configure set source_profile admin-base --profile admin-mfa
```

*Verify:* `aws s3 ls --profile admin-base` returns **`AccessDenied`**, while bare `aws s3 ls` automatically assumes `AdminRole` with MFA. Once confirmed, remove the backup: `rm -f ~/.aws/credentials.bak`.

---

### 8.10 Emergency Session Revocation & Full Teardown / Rollback

* **Immediately invalidate all active temporary sessions on `AdminRole`** (adds an explicit `Deny` inline policy using `aws:TokenIssueTime`):

```bash
cat > revoke-sessions.json <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "DateLessThan": {
                    "aws:TokenIssueTime": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
                }
            }
        }
    ]
}
EOF

aws iam put-role-policy \
  --role-name AdminRole \
  --policy-name AWSRevokeOlderSessions \
  --policy-document file://revoke-sessions.json \
  --profile admin-mfa

rm -f revoke-sessions.json
```

*Verify:* `aws iam list-role-policies --role-name AdminRole --profile admin-mfa` includes `AWSRevokeOlderSessions`.

* **Full teardown of `AdminRole`, policies, and virtual MFA device** *(ensure you still have another admin or Root access path before running)*:

```bash
aws iam detach-role-policy \
  --role-name AdminRole \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role-policy \
  --role-name AdminRole \
  --policy-name AWSRevokeOlderSessions 2>/dev/null || true
aws iam delete-role --role-name AdminRole

aws iam delete-user-policy \
  --user-name admin \
  --policy-name AllowAssumeAdminRole

aws iam deactivate-mfa-device \
  --user-name admin \
  --serial-number arn:aws:iam::123456789012:mfa/admin-phone
aws iam delete-virtual-mfa-device \
  --serial-number arn:aws:iam::123456789012:mfa/admin-phone
```

*Verify:* `aws iam get-role --role-name AdminRole` returns `NoSuchEntity`, and `aws iam list-mfa-devices --user-name admin` returns `[]`.

---

## 9. CLI Reference: Finding IAM Roles & Inspecting Policies

When debugging `AccessDenied` errors or auditing an existing AWS account, start by confirming your active identity, then locate the target role and inspect **both** sides of its anatomy (its **Trust Policy** and its **Permissions Policies**).

### 1. Check Your Current Identity

Always verify which AWS account, IAM user, or assumed role your current CLI session is using:

```bash
aws sts get-caller-identity
```

Sample output:
```json
{
    "UserId": "AIDA1234567890EXAMPLE",
    "Account": "123456789012",
    "Arn": "arn:aws:iam::123456789012:user/dev-test"
}
```
*(After assuming a role, `Arn` changes to `arn:aws:sts::123456789012:assumed-role/AppBackendRole/<session-name>`.)*

### 2. Find & Filter IAM Roles

```bash
# List all IAM roles and their ARNs in the current account
aws iam list-roles --query 'Roles[*].[RoleName,Arn]' --output table

# Search for a specific role by keyword (e.g., containing "AppBackend")
aws iam list-roles \
  --query "Roles[?contains(RoleName, 'AppBackend')].[RoleName,Arn]" \
  --output table
```

Sample output:
```text
------------------------------------------------------------------------------------------------
|                                           ListRoles                                          |
+-----------------+----------------------------------------------------------------------------+
|  AppBackendRole |  arn:aws:iam::123456789012:role/AppBackendRole                             |
+-----------------+----------------------------------------------------------------------------+
```

### 3. Inspect the Trust Policy ("Who can assume this role?")

In the AWS IAM API/CLI, a role's **Trust Policy** is stored in the `AssumeRolePolicyDocument` field. Use `get-role` with `--query 'Role.AssumeRolePolicyDocument'` to inspect it directly:

```bash
aws iam get-role \
  --role-name AppBackendRole \
  --query 'Role.AssumeRolePolicyDocument'
```

Sample output (Pattern A — direct user):
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::123456789012:user/dev-test"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
```

### 4. Inspect the Permissions Policies ("What can this role do?")

AWS IAM stores **Managed Policies** (AWS-managed or customer-managed) and **Inline Policies** separately. Always check **both** when verifying what a role is allowed to do (or checking whether an `AWSRevokeOlderSessions` inline Deny policy is attached):

```bash
# 1. List attached Managed Policies
aws iam list-attached-role-policies --role-name AppBackendRole
```
```json
{
    "AttachedPolicies": []
}
```

```bash
# 2. List embedded Inline Policies
aws iam list-role-policies --role-name AppBackendRole
```
```json
{
    "PolicyNames": []
}
```

> **Tip**: If **both** lists are empty (as above, before Step 5), the role can be assumed (if the Trust Policy allows it), but has **zero** AWS resource permissions once assumed. If an inline policy name is returned, inspect its JSON document with:
> ```bash
> aws iam get-role-policy --role-name AppBackendRole --policy-name <POLICY_NAME>
> ```

---

## 10. From This Lab to Modern Production

Using IAM Users (`AKIA...` keys) and IAM Groups is the clearest way to learn how Trust Policies, Double-Lock evaluation, and STS session revocation work. In modern production environments, however, teams eliminate static `AKIA...` keys wherever possible:

* **Human Engineers**: Authenticate through **AWS IAM Identity Center (SSO)** using `aws sso login` or Console Role Switching (backed by SAML/SSO federation).
* **CI/CD & Terraform Pipelines**: Authenticate via **OIDC Federation** (`sts:AssumeRoleWithWebIdentity`), e.g., GitHub Actions OIDC trusting a specific repo and branch.
* **AWS Compute Workloads**: Receive platform-vended Roles automatically — **EC2 IMDSv2**, **EKS Pod Identity / IRSA**, and **Lambda Execution Roles**.

Even as the front-door authentication method modernizes, **the exact same engine runs underneath**: every one of those paths still evaluates a Role's Trust Policy + `Condition` guardrails and issues the same three temporary `ASIA...` STS credentials.

---

## 11. Summary for Certification Exams

1. **Same-Account Direct Resource Policy uses OR Logic (with caveats)**: When no explicit `Deny`, SCP, RCP, Permissions Boundary, or Session Policy blocks the call, a same-account Trust Policy that names a user directly allows `sts:AssumeRole` without a user identity policy.
2. **Account Root (`:root`) Delegation requires AND Logic (Double-Lock)**: Specifying `:root` delegates authority to the account; the caller (or their IAM Group) **must** also have an identity policy allowing `sts:AssumeRole`. Pair `:root` with `Condition` guardrails (`aws:PrincipalArn`, `aws:PrincipalOrgID`, `sts:ExternalId`, MFA) in production.
3. **Cross-Account Access ALWAYS requires AND Logic**: Even if you name a specific user cross-account, both the calling account's identity policy and the target role's trust policy must explicitly allow the request.
4. **IAM Groups cannot be Principals (and deleted Principals become `AIDA...`/`AROA...`)**: Trust Policies cannot name IAM Groups and are capped at 2,048 characters (excluding whitespace). Hardcoded user/role ARNs also break into orphaned unique IDs if deleted and recreated.
5. **Group Removal Blocks Future Assumes — Not Active Sessions**: Removing a user from an IAM Group stops new `sts:AssumeRole` calls, but existing `ASIA...` tokens remain valid until expiration unless you attach an explicit `Deny` conditioned on `aws:TokenIssueTime` (Revoke Active Sessions).

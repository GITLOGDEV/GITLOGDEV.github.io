---
title: "AWS IAM EP02 | AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, MFA Hardening, and Session Revocation"
date: 2026-12-19T03:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "STS", "MFA", "GetSessionToken", "Terraform", "IAM Groups", "Session Revocation", "Cloud Security", "Architecture"]
aliases: ["/aws/iam/aws-iam-assume-role-root-vs-user-deep-dive/", "/posts/aws-iam-assume-role-root-vs-user-deep-dive/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Episode 2 of the AWS IAM series: comparing ':root' vs ':user/name' in Trust Policies, Double-Lock AND logic, scaling access with IAM Groups, hardening ':root' with Condition guardrails, revoking active STS sessions with aws:TokenIssueTime, a complete 10-step MFA-protected AdminRole hardening lab with troubleshooting and residual-risk analysis, plus AssumeRole vs. GetSessionToken and Terraform MFA workflows."
---

## Official Documentation & Series Links
* **Previous Episode:** [AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/)
* **Next Episode:** [AWS IAM EP03 | Permissions Policy vs. Resource Policy: Two-Role Collision Lab, Managed Policies & 5-Second Debugging](/aws/iam/aws-iam-ep03-permissions-vs-resource-policy-explicit-deny/)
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

Why did it work without any identity policies the first time? Why did changing the principal to `:root` break access? And why do production teams typically prefer `:root` (paired with IAM policies, `Condition` guardrails, or SSO/Federation) over hardcoding individual IAM usernames?

Let's trace the AWS policy evaluation engine, compare both approaches in real enterprise environments, walk through two end-to-end labs — including the offboarding trap and MFA-protected `AdminRole` hardening — and clarify `AssumeRole` vs. `GetSessionToken` plus Terraform MFA usage.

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

### Pattern B: Account Root Delegation in Trust Policy (Recommended for IAM Users / Account Delegation)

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

> **Note on `:root`**: In IAM policies, specifying `"arn:aws:iam::123456789012:root"` does **not** mean "grant access only to the email/password Root User." It represents the **entire AWS Account boundary** — delegating access control to the account's IAM administrators. (Technically, it also encompasses the Account Root User, but it does **not** automatically allow regular IAM users to assume the role without an explicit identity-based policy.)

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
          dev-test calls sts:AssumeRole (same-account)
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
  Even if `dev-test` has `AdministratorAccess` or an explicit `sts:AssumeRole` identity policy, the call is **immediately denied** — an identity policy alone cannot bypass a missing trust relationship.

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
| **2,048-Character Default Quota** | **Fails at scale** (max ~32 for 56-char ARNs; fewer with longer paths/conditions) | **Stays compact** (1 Principal ARN; watch `Condition` growth) |
| **Employee Offboarding** | **High Risk**: Must edit every role's trust policy | **Centralized**: Remove from group/delete user to block new `AssumeRole` calls (+ revoke active sessions if immediate cutoff is needed) |
| **Deleted-Principal Trap** | **Breaks on recreate**: ARN turns into `AIDA...`/`AROA...` unique ID | **Immune**: Role never hardcodes user/role unique IDs |
| **IAM Group Support** | **Impossible** (Groups cannot be Principals) | **Full Support** (Attach `sts:AssumeRole` to an IAM Group) |
| **Infrastructure as Code** | High churn (constantly editing role templates) | Low churn (updated mainly for guardrails or session duration) |

---

## 6. The Four Enterprise Realities (Plus Production Guardrails)

### Reality 1: The 2,048-Character Default Quota

In AWS IAM, role trust policies have a **default quota of 2,048 characters** (excluding whitespace such as spaces and newlines).

A typical enterprise user ARN:
```text
arn:aws:iam::123456789012:user/engineering-backend-alice
```
That single ARN is **56 characters**. With minimal non-whitespace JSON boilerplate (106 characters, plus quotes and commas between entries), `n` such ARNs consume `105 + 59n` characters: **32 ARNs** total 1,993 characters, and adding the **33rd** pushes the policy to **2,052 characters**, causing `aws iam update-assume-role-policy` to fail *(even fewer if you include longer IAM paths, multiple statements, or `Condition` blocks)*:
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
> Removing a user from an IAM Group — or even deleting the IAM user — **does not invalidate `ASIA...` temporary credentials that were already issued**. Those STS tokens remain valid until their `Expiration` time (default **1 hour**, role maximum configurable up to **12 hours**).
>
> To cut off in-flight sessions immediately, you must **Revoke Active Sessions** on the role by attaching an inline explicit `Deny` policy conditioned on `aws:TokenIssueTime`. Note the blast radius: revoking sessions on `AppBackendRole` invalidates **every older session on that role (including `dev-bob`'s)** — the difference is that `dev-bob` is still in `BackendTeam` and can immediately call `sts:AssumeRole` to get a fresh session, while `dev-test` cannot. We prove this live in Step 7 below.

---

### Reality 4: The Deleted-Principal `AIDA...` / `AROA...` Trap

What if someone asks: *"I only have one service user, so I'll never hit 2,048 characters and I don't need an IAM Group — why not hardcode Pattern A?"*

Because AWS internally binds direct IAM user/role Principals in Trust Policies to their **unique ID**, not just their friendly name:
* If `arn:aws:iam::123456789012:user/dev-test` is deleted, AWS converts the Principal in the Trust Policy to its orphaned unique ID (`AIDA...` for IAM users, `AROA...` for IAM roles).
* Even if you immediately recreate a brand-new user with the **exact same name** `dev-test`, it receives a **new** `AIDA...` ID and will be **denied** until someone manually updates the Trust Policy.

Delegating to `:root` avoids this silent breakage.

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
        }
      }
    }
  ]
}
```

*(Note: `aws-reserved/sso.amazonaws.com/*` roles are normally used directly by IAM Identity Center Console/CLI sessions; they typically only appear as `AssumeRole` callers during cross-role chaining.)*

> **Do NOT Mix `aws:MultiFactorAuthPresent` into the Same Statement as SSO or Role-Chained Callers:**  
> Multiple condition keys in the same `Condition` block are evaluated with **AND** logic. IAM Roles — including SSO reserved roles and role-chained sessions — generally do **not** carry `aws:MultiFactorAuthPresent: true` when calling `sts:AssumeRole`. If you require MFA for IAM users calling `AssumeRole`, place it in a **separate statement** targeting those users **and remove `user/dev-*` from `TrustAccountWithGuardrails` above** (otherwise the two `Allow` statements evaluate with **OR** logic, and the first statement will still allow `user/dev-*` without MFA):
>
> ```json
> {
>   "Sid": "AllowIamUsersWithMFAOnly",
>   "Effect": "Allow",
>   "Principal": {
>     "AWS": "arn:aws:iam::123456789012:root"
>   },
>   "Action": "sts:AssumeRole",
>   "Condition": {
>     "ArnLike": {
>       "aws:PrincipalArn": "arn:aws:iam::123456789012:user/dev-*"
>     },
>     "Bool": {
>       "aws:MultiFactorAuthPresent": "true"
>     }
>   }
> }
> ```

Other common production `Condition` keys include `aws:PrincipalOrgID` (restrict to your AWS Organization) and `sts:ExternalId` (prevent confused-deputy attacks for cross-account third-party roles).

---

## 7. Step-by-Step Hands-On Reproduction (Sanitized)

Continuing with `dev-test` and `AppBackendRole` from [EP01](/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/), here is how to reproduce every concept — including the active-session revocation finale — in an AWS sandbox. Replace `123456789012` with your own AWS Account ID.

*(Shell & propagation note: Commands below use **Bash** syntax — `cat <<EOF`, `export`, `unset`. On Windows, run them inside **WSL** or **Git Bash**. If you execute steps rapidly and see an unexpected result after an IAM change, wait 10–30 seconds for IAM propagation and retry.)*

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
        "Expiration": "2026-12-19T04:00:00Z"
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
                              ├──> [Group: BackendTeam] ──(sts:AssumeRole)──> [Role: AppBackendRole]
  [dev-bob  (AKIA... keys)] ──┘    (holds AllowAssumeAppBackendRole)          ├─ Trust: :root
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

#### 6.5 Automatic STS Credential Renewal for `dev-bob` (No More Manual `export`)

You never need to manually run `aws sts assume-role` and copy-paste environment variables every hour when credentials expire. Now that `dev-bob` can assume `AppBackendRole` via `BackendTeam`, wire `source_profile` and `role_arn` into `~/.aws/config` so the AWS CLI handles credential exchange, caching, and expiry refresh automatically:

```bash
# Clear any manually exported ASIA... env vars first so they don't override --profile
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

aws configure set source_profile dev-bob --profile backend-role
aws configure set role_arn arn:aws:iam::123456789012:role/AppBackendRole --profile backend-role
```

**Verify it works:**
```bash
aws sts get-caller-identity --profile backend-role
aws s3 ls --profile backend-role
```
If `get-caller-identity` returns `arn:aws:sts::123456789012:assumed-role/AppBackendRole/botocore-session-...`, automatic renewal is active.

**How automatic refresh works under the hood:**
* **Local CLI (`~/.aws/cli/cache/`)**: The CLI caches the three temporary `ASIA...` keys locally and reuses them across commands. When the 1-hour session expires, the next command detects the expired cache and **silently calls `sts:AssumeRole` again using `dev-bob`** to mint fresh keys. *(If `mfa_serial` is configured, as in Section 8, the CLI prompts once for a 6-digit MFA code to renew.)*
* **Local Code / AWS SDKs (Python `boto3`, Go, Node.js)**: Point your SDK session/client at the `backend-role` profile — the SDK tracks the `Expiration` timestamp in memory and automatically calls `sts:AssumeRole` before expiry.
* **AWS Compute Workloads (EC2 / ECS / Lambda / EKS)**: Attach `AppBackendRole` directly to the compute resource (IMDSv2 Instance Profile, ECS Task Role, Lambda Execution Role, or EKS Pod Identity / IRSA). AWS rotates fresh temporary credentials before expiry with **zero** static `AKIA...` keys.
* **IAM Identity Center (SSO)**: After `aws sso login`, the CLI automatically refreshes the underlying role credentials until the outer SSO session (typically 8–12 hours) expires.

> **Tip (`MaxSessionDuration` & `duration_seconds`):** If refreshing every hour feels too frequent, raise the role's `MaxSessionDuration` (up to 12 hours / `43200` seconds) and set `duration_seconds` in `~/.aws/config` (e.g., `aws configure set duration_seconds 14400 --profile backend-role`).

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
Now export the **saved `ASIA...` credentials** that `dev-test` obtained in Step 6.4 *before* being removed from `BackendTeam`:

```bash
unset AWS_PROFILE
export AWS_ACCESS_KEY_ID="<DEV_TEST_SAVED_ASIA_KEY>"
export AWS_SECRET_ACCESS_KEY="<DEV_TEST_SAVED_SECRET>"
export AWS_SESSION_TOKEN="<DEV_TEST_SAVED_SESSION_TOKEN>"

aws s3 ls
```
👉 **Result**: **STILL SUCCEEDS!** Even though `dev-test` is no longer in `BackendTeam`, the already-minted STS session token remains valid until its `Expiration` timestamp (default 1 hour).

#### 7.3 True Bleeding-Stop: Revoke Active Sessions (`aws:TokenIssueTime`)
To immediately terminate all in-flight sessions on `AppBackendRole`, attach an inline explicit `Deny` policy conditioned on `aws:TokenIssueTime`.

* **Via AWS Console**: Go to **IAM → Roles → `AppBackendRole` → Revoke sessions → Revoke active sessions**.
* **Via AWS CLI** (exact equivalent of the Console button — you **must** `unset` the `ASIA...` env vars first, because environment variables take precedence over `--profile`):

```bash
# Ensure local clock is synced to UTC (compare against your phone or NTP)
date -u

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

# Allow brief IAM policy propagation before re-testing
sleep 10
```

#### 7.4 Re-Test `dev-test`'s Saved Session (and Compare with `dev-bob`)
Wait a few seconds after `put-role-policy` (and verify your local clock wasn't behind AWS UTC — if it was, `dev-test`'s old token could briefly still pass). Export `dev-test`'s saved `ASIA...` credentials again and run `aws s3 ls`:
```bash
export AWS_ACCESS_KEY_ID="<DEV_TEST_SAVED_ASIA_KEY>"
export AWS_SECRET_ACCESS_KEY="<DEV_TEST_SAVED_SECRET>"
export AWS_SESSION_TOKEN="<DEV_TEST_SAVED_SESSION_TOKEN>"

aws s3 ls
```
👉 **Result**: **`AccessDenied`!** The explicit `Deny` on `aws:TokenIssueTime` kills the in-flight session.

**Does this kick out everyone else using `AppBackendRole`?**
**Yes — it "clears the room" for all old sessions on the role, without permanently revoking active team members.** Look closely at the `AWSRevokeOlderSessions` JSON above: the inline `Deny` policy is attached directly to `AppBackendRole` and its `Condition` only filters on `aws:TokenIssueTime < ${CUTOFF_TIME}`, with no filter on *who* assumed the role. Every `ASIA...` token issued before `${CUTOFF_TIME}` is invalidated immediately — which is the exact underlying logic of the **Revoke active sessions** button in the AWS IAM Console (it always operates at **Role granularity**).

Here is how the two users diverge right after the cutoff:
* **Offboarded `dev-test` (removed from `BackendTeam`)**: His existing `ASIA...` session immediately fails with `AccessDenied`. Because he is no longer in `BackendTeam`, he can never call `sts:AssumeRole` again — access is permanently terminated.
* **Active `dev-bob` (still in `BackendTeam`)**: Any `ASIA...` session he minted *before* `${CUTOFF_TIME}` is also invalidated, **but** because he still has `sts:AssumeRole` permission, running `aws sts assume-role --profile dev-bob` (or letting the CLI/SSO auto-refresh) immediately issues a fresh `ASIA...` token stamped *after* `${CUTOFF_TIME}`, restoring S3 access right away.

> **Production Detail — Targeted Single-User Revocation:**
> On a shared role used by dozens of engineers or live services, a role-wide `AWSRevokeOlderSessions` causes a brief wave of `AccessDenied` errors for everyone until each caller re-assumes the role. To evict **only one specific user** without disrupting other active sessions, callers must use distinguishable session identities (e.g., a predictable `RoleSessionName` enforced via SSO or `sts:RoleSessionName` policy), and you add a second filter to the same `Condition` block matching `aws:userid` (`<RoleUniqueId>:<RoleSessionName>`):
> ```json
> "Condition": {
>   "DateLessThan": {
>     "aws:TokenIssueTime": "2026-01-01T12:00:00Z"
>   },
>   "StringLike": {
>     "aws:userid": "*:dev-test*"
>   }
> }
> ```
> Because IAM evaluates multiple condition keys in the same `Condition` block with logical **AND**, only pre-cutoff sessions whose `RoleSessionName` matches `dev-test*` are denied.

*(Clear the temporary shell variables before continuing: `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.)*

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

Finally, remove the temporary `[dev-test]`, `[dev-bob]`, and `[profile backend-role]` profiles from `~/.aws/credentials` and `~/.aws/config`, and delete the local lab JSON files (`trust-*.json`, `user-assume-policy.json`, `revoke-older-sessions.json`).

---

## 8. Bonus Hands-On Lab: Hardening IAM Users (Admin & Common Team Users) with MFA-Protected Roles

A common real-world application of `:root` + `Condition` guardrails is hardening a break-glass or sandbox `admin` IAM user so its long-lived `AKIA...` keys **hold zero direct AWS permissions** and can **only** assume an MFA-protected `AdminRole` to obtain short-lived `ASIA...` credentials.

Think of it as **a safe vs. a pocket**: leaving `AdministratorAccess` on `user/admin` puts a master key in your pocket with no expiry; moving it onto `AdminRole` locks it inside a safe that has **no static `AKIA...` keys** — the Trust Policy guards the door, and `AdministratorAccess` only activates after MFA succeeds.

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

*Verify:* Run these checks interactively (rather than inside a `set -e` script): your active identity has IAM permissions; on a fresh setup, `get-role` returns `NoSuchEntity`, `list-mfa-devices` returns `"MFADevices": []` (or `NoSuchEntity` if `admin` does not exist yet), and `date -u` is within a few seconds of your phone's UTC clock.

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

*(Default session duration is 1 hour / `3600` seconds; the role's `--max-session-duration` can be set between `3600` and `43200` seconds / 1–12 hours. Set `14400` for 4 hours if you want fewer MFA prompts, keeping in mind a wider window increases exposure if a temporary cache leaks.)*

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

Notice we intentionally do **not** leave `iam:CreateVirtualMFADevice` or `iam:EnableMFADevice` on `user/admin`, so a leaked `AKIA...` key cannot bind a rogue MFA device:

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
(umask 077; aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name admin-phone \
  --outfile mfa-seed.txt \
  --bootstrap-method Base32StringSeed)

ls -la mfa-seed.txt
```

*Verify:* Outputs `arn:aws:iam::123456789012:mfa/admin-phone`, and `mfa-seed.txt` has permissions `-rw-------`.

Import the seed into your authenticator app (choose Option A or Option B):

* **Option A (Manual entry — works on every OS):**
```bash
cat mfa-seed.txt; echo
```
In your authenticator app, choose **Enter a setup key** and select **Time-based (TOTP)**.

* **Option B (Terminal QR code — `apt-get` is for Debian/Ubuntu/WSL; Git Bash does not include `apt-get`; macOS users can run `brew install qrencode` or use Option A):**
```bash
sudo apt-get update && sudo apt-get install -y qrencode
printf 'otpauth://totp/AWS-123456789012:admin?secret=%s&issuer=AWS\n' \
  "$(tr -d '[:space:]' < mfa-seed.txt)" | qrencode -t ansiutf8
# Scan with your phone first, then clear screen & scrollback:
# clear && printf '\033[3J'
```

Wait for **two consecutive 6-digit TOTP codes** (replace `CODE1` and `CODE2`), bind the MFA device, and shred the seed file:

```bash
aws iam enable-mfa-device \
  --user-name admin \
  --serial-number arn:aws:iam::123456789012:mfa/admin-phone \
  --authentication-code1 "CODE1" \
  --authentication-code2 "CODE2"

shred -u mfa-seed.txt 2>/dev/null || rm -f mfa-seed.txt
```

*Verify:*
```bash
aws iam list-mfa-devices --user-name admin
ls -la mfa-seed.txt
```
`MFADevices` contains `arn:aws:iam::123456789012:mfa/admin-phone`, and `ls` reports `No such file or directory`.

---

### 8.6 Configure `[profile admin-mfa]` in `~/.aws/config`

This adds a new MFA role profile without modifying any other profiles already in `~/.aws/config`. *(Privacy reminder: if your `~/.aws/config` also contains SSO settings or other Account IDs, crop or redact them before sharing screenshots or recordings.)*

```bash
aws configure set source_profile default --profile admin-mfa
aws configure set role_arn arn:aws:iam::123456789012:role/AdminRole --profile admin-mfa
aws configure set mfa_serial arn:aws:iam::123456789012:mfa/admin-phone --profile admin-mfa

tail -n 10 ~/.aws/config
```

*(If you increased `--max-session-duration` to `14400` in Step 8.2, also run: `aws configure set duration_seconds 14400 --profile admin-mfa`.)*

*Verify:* The tail of `~/.aws/config` displays `[profile admin-mfa]` with `source_profile`, `role_arn`, and `mfa_serial`, leaving any other profiles untouched.

---

### 8.7 Verify `admin-mfa` Before Removing Direct Permissions

*(Requires a recent AWS CLI v2 release for `aws configure export-credentials`.)*

```bash
aws sts get-caller-identity --profile admin-mfa
aws s3 ls --profile admin-mfa
env | grep -oE '^AWS_[A-Z_]+'
aws configure export-credentials --profile admin-mfa | grep Expiration
```

*Verify:*
1. The first command prompts for your 6-digit MFA code, exchanges it for temporary `ASIA...` credentials in the background, and prints `arn:aws:sts::123456789012:assumed-role/AdminRole/botocore-session-...`.
2. `aws s3 ls --profile admin-mfa` lists your buckets without prompting for MFA again.
3. `env` shows no conflicting `AWS_*` overrides.
4. `export-credentials` prints the session `Expiration`. *(If you see `AccessDenied` right after creating the policy, wait 10–60 seconds for IAM propagation and retry.)*

> **Why No `export` Is Needed Here — and Why MFA Can Re-Prompt After ~45 Minutes:**  
> Unlike `[profile dev-test]` (an empty block that prints raw STS JSON without caching), setting `source_profile` + `role_arn` + `mfa_serial` triggers AWS CLI / `botocore` to call `AssumeRole` automatically (using session name `botocore-session-...`) and cache the temporary credentials in `~/.aws/cli/cache/*.json`. For a 1-hour session, `botocore` typically refreshes the cache **roughly 10–15 minutes before expiration** — so calling `--profile admin-mfa` again after ~45 minutes will prompt for a fresh MFA code.

---

### 8.8 Detach `AdministratorAccess` from `user/admin` and Run 5 Acceptance Checks

Only run this **after Step 8.7 succeeds completely** — and make sure you have a recovery path (backup MFA, another admin, or accessible Root login) in case you lose access to your authenticator app:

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

*Verify:* The first three commands return JSON objects showing `"AttachedPolicies": []`, `"PolicyNames": ["AllowAssumeAdminRole"]`, and `"Groups": []`. Commands 4 and 5 both return **`AccessDenied`** *(if command 4 still succeeds briefly due to IAM propagation delay, wait 30–60 seconds and re-test)*.

---

### 8.9 (Optional) Make MFA `AdminRole` Your `default` Profile

To avoid typing `--profile admin-mfa` on every command, rename `[default]` in `~/.aws/credentials` to `[admin-base]` and wire `[default]` in `~/.aws/config` to assume `AdminRole` via MFA. *(Note: `sed -i` below uses GNU `sed` syntax; on macOS, use `sed -i '' 's/^\[default\]/[admin-base]/' ~/.aws/credentials`.)*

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

*(If you set `duration_seconds 14400` in Step 8.6, sync it to `[default]` as well: `aws configure set duration_seconds 14400`. Also set `region` on `[default]` if it isn't already configured, otherwise regional commands such as EC2 will require one.)*

*Verify:* `aws s3 ls --profile admin-base` returns **`AccessDenied`**, while bare `aws s3 ls` automatically assumes `AdminRole` with MFA. Once confirmed, remove the backup: `rm -f ~/.aws/credentials.bak`.

---

### 8.10 Emergency Session Revocation & Full Teardown

* **Immediately invalidate all active temporary sessions on `AdminRole`** (adds an explicit `Deny` inline policy using `aws:TokenIssueTime`). *Note: running this with `--profile admin-mfa` also revokes **your own** current active session:*

```bash
# Ensure local clock is synced to UTC (if behind AWS UTC, recently minted tokens could briefly stay valid)
date -u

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

*Verify:* Wait ~10 seconds for IAM propagation. Running `aws iam list-role-policies --role-name AdminRole --profile admin-mfa` immediately will likely return `AccessDenied` (because AWS CLI reuses the locally cached, now-revoked token). Clear the cached role credentials (`rm -f ~/.aws/cli/cache/*.json`) and re-run it to trigger a fresh MFA prompt and confirm `AWSRevokeOlderSessions` appears.

* **Full teardown of `AdminRole`, policies, and virtual MFA device** — **do NOT run this sequence with `--profile admin-mfa`**, because detaching `AdministratorAccess` or deleting `AdminRole` mid-way will cut off your own permissions for the remaining commands. Execute it from a **separate admin or Root identity**. *(Note: this teardown leaves `user/admin` as an unprivileged user with no policies attached — delete the test user or re-attach permissions afterward if desired.)*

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

*Verify:* `aws iam get-role --role-name AdminRole` returns `NoSuchEntity`, and `aws iam list-mfa-devices --user-name admin` returns `"MFADevices": []`. Afterward, remove `[profile admin-mfa]` from `~/.aws/config`, clear `~/.aws/cli/cache/` if desired, and restore `[admin-base]` back to `[default]` in `~/.aws/credentials` (plus remove the 3 `default` lines in `~/.aws/config`) if you ran Step 8.9.

---

### 8.11 Residual Risk Boundaries (If `user/admin`'s `AKIA...` Leaks)

Assuming `user/admin` has zero direct policies/groups and `AdminRole` enforces both `aws:MultiFactorAuthPresent: "true"` and `aws:PrincipalArn`:

| Action Attempted with Only Leaked `AKIA...` | Typical Result | Why |
| :--- | :--- | :--- |
| Direct S3 / EC2 / IAM API calls | `AccessDenied` | `user/admin` holds no business permissions |
| `sts:AssumeRole` to `AdminRole` without MFA | `AccessDenied` | Blocked by Trust Policy condition |
| `aws sts get-caller-identity` | Succeeds | Requires no IAM permission; reveals only Account ID, UserId, and ARN |

*(Also double-check that no S3 bucket policy, KMS key policy, or separate role Trust Policy directly names `user/admin`, and that no `iam:CreateVirtualMFADevice` / `iam:EnableMFADevice` permissions remain.)*

Even with MFA hardening active, watch out for **3 residual risks**:
1. **Un-expired `ASIA...` temporary credentials** (for example, copied from `~/.aws/cli/cache/` or exported shell variables): deleting `mfa-seed.txt` or editing the Trust Policy won't block an already-minted token — use `AWSRevokeOlderSessions` (Step 8.10) to cut it off.
2. **Other entry points**: other static keys in `~/.aws/credentials`, cached SSO sessions, any identity holding `iam:UpdateAssumeRolePolicy`, or the Account Root User.
3. **Human mistakes while inside `AdminRole`**: MFA doesn't prevent accidental deletions. Consider adding a day-to-day `ReadOnlyRole` alongside `AdminRole`.

*(And note on `mfa-seed.txt`: deleting the local file only prevents future theft — if it ever appeared on screen, in logs, or in Git, deactivate and replace the MFA device. In production, always deactivate and rotate any confirmed-leaked `AKIA...` key regardless.)*

---

### 8.12 Quick Troubleshooting Reference (CLI MFA Errors)

| Error | Common Cause | Fix |
| :--- | :--- | :--- |
| `EntityAlreadyExists` | A virtual MFA device was created earlier but never bound or deleted | Check `aws iam list-virtual-mfa-devices --assignment-status Unassigned` and delete it, or pick a new name |
| `InvalidAuthenticationCode` / `MultiFactorAuthentication failed` | Codes weren't consecutive, typed too slowly, seed typo, or clock drift | Check `date -u` and phone auto time sync, then enter two brand-new consecutive codes |
| `AccessDenied` (on IAM setup/binding commands) | Active profile lacks IAM permissions (e.g., bare `admin`) | Append `--profile admin-mfa` (or use another admin profile) |
| `LimitExceeded` | User reached max assigned MFA devices | Deactivate and delete an old test device first |
| `AccessDenied` even after entering MFA code | Trust Policy mismatch, missing `AllowAssumeAdminRole`, or wrong `mfa_serial` | Compare `list-mfa-devices` output against `get-role` Trust Policy |

---

### 8.13 Extending MFA to Common / Team Users (`dev-bob` in `BackendTeam` → `AppBackendRole`)

The `AdminRole` lab above locks `aws:PrincipalArn` to a single `user/admin`. For **common / non-admin developers** (such as `dev-bob` or any engineer in `BackendTeam`), you want **every member of the IAM Group** to share the same role (`AppBackendRole`) while still requiring MFA:

| Dimension | Break-Glass Admin (`user/admin` → `AdminRole`) | Common / Team User (`dev-bob` in `BackendTeam` → `AppBackendRole`) |
| :--- | :--- | :--- |
| **Who grants `sts:AssumeRole`?** | Inline policy on `user/admin` | Policy attached to IAM Group (`BackendTeam`) |
| **Role Trust Policy `Principal`** | `arn:aws:iam::123456789012:root` | `arn:aws:iam::123456789012:root` |
| **Role Trust Policy `Condition`** | `aws:MultiFactorAuthPresent: "true"` **AND** `aws:PrincipalArn: "...:user/admin"` | `aws:MultiFactorAuthPresent: "true"` **only** (group membership controls *who* can assume it) |
| **MFA Device** | `mfa/admin-phone` bound to `user/admin` | Each user binds their own device (e.g. `mfa/dev-bob-phone` bound to `dev-bob`) |
| **Local CLI Profile** | `[profile admin-mfa]` (`source_profile`, `role_arn`, `mfa_serial`) | `[profile backend-role]` (`source_profile dev-bob`, `role_arn`, `mfa_serial`) |

#### 1. Require MFA on `AppBackendRole`'s Trust Policy (No Single-User `PrincipalArn` Lock)

Notice we keep `:root` and `aws:MultiFactorAuthPresent: "true"`, without restricting `aws:PrincipalArn`, so any member of `BackendTeam` can assume the role once they present their own MFA code:

```bash
cat > trust-backend-mfa.json <<'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RequireMFAForTeamAssumeRole",
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::123456789012:root"
            },
            "Action": "sts:AssumeRole",
            "Condition": {
                "Bool": {
                    "aws:MultiFactorAuthPresent": "true"
                }
            }
        }
    ]
}
EOF

aws iam update-assume-role-policy \
  --role-name AppBackendRole \
  --policy-document file://trust-backend-mfa.json \
  --profile admin-mfa

rm -f trust-backend-mfa.json
```

#### 2. Bind a Virtual MFA Device to the Common User (`dev-bob`)

As an administrator (`--profile admin-mfa`), create and bind a virtual MFA device for `dev-bob` (or in larger orgs, delegate self-service MFA setup or use IAM Identity Center / SSO):

```bash
(umask 077; aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name dev-bob-phone \
  --outfile dev-bob-mfa-seed.txt \
  --bootstrap-method Base32StringSeed \
  --profile admin-mfa)

# Import dev-bob-mfa-seed.txt into dev-bob's authenticator app, then bind with 2 consecutive codes:
aws iam enable-mfa-device \
  --user-name dev-bob \
  --serial-number arn:aws:iam::123456789012:mfa/dev-bob-phone \
  --authentication-code1 "CODE1" \
  --authentication-code2 "CODE2" \
  --profile admin-mfa

shred -u dev-bob-mfa-seed.txt 2>/dev/null || rm -f dev-bob-mfa-seed.txt
```

#### 3. Add `mfa_serial` to `dev-bob`'s `[profile backend-role]` in `~/.aws/config`

Building directly on Step 6.5, attach `dev-bob`'s MFA serial ARN to the `backend-role` profile:

```bash
aws configure set source_profile dev-bob --profile backend-role
aws configure set role_arn arn:aws:iam::123456789012:role/AppBackendRole --profile backend-role
aws configure set mfa_serial arn:aws:iam::123456789012:mfa/dev-bob-phone --profile backend-role
```

#### 4. Verify MFA Enforcement for `dev-bob`

```bash
# 1. Direct AssumeRole WITHOUT MFA now fails immediately
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-bob-no-mfa \
  --profile dev-bob
# 👉 Result: AccessDenied

# 2. Using --profile backend-role prompts for dev-bob's 6-digit MFA code, caches ASIA..., and succeeds
aws sts get-caller-identity --profile backend-role
aws s3 ls --profile backend-role
# 👉 Result: SUCCESS (and auto-renews via ~/.aws/cli/cache/ when expired)
```

*(Important: if a workload such as EC2, Lambda, or GitHub Actions OIDC also assumes `AppBackendRole`, keep a **separate** Trust Policy statement for that service/OIDC principal without `aws:MultiFactorAuthPresent`, since non-human principals never have MFA.)*

---

## 9. Going Deeper: `AssumeRole` vs. `GetSessionToken`, Other STS Entry Points, & Terraform

### 9.1 Why `sts:AssumeRole` Is Preferred Over `sts:GetSessionToken` for Static-Key MFA

With long-lived `AKIA...` keys in CLI/API calls, **there is no field inside a normal S3/EC2 request signature to carry a 6-digit MFA code**. That's why CLI MFA generally requires exchanging your static key + TOTP code at STS first for the temporary trio (`ASIA...` Access Key, Secret Key, and Session Token).

Both `sts:AssumeRole` and `sts:GetSessionToken` only prompt for **1 MFA code per session**, and repeat S3/EC2 calls reuse the token without re-prompting. The real difference is whether the issued "wristband" carries the MFA stamp downstream — and how fragile the policy setup is:

| Dimension | `sts:GetSessionToken` | `sts:AssumeRole` (`AdminRole` Approach) |
| :--- | :--- | :--- |
| **MFA prompts per session** | 1 time when minting credentials | 1 time when assuming the role |
| **Carries MFA context downstream?** | **Yes** (`aws:MultiFactorAuthPresent: true`, `aws:MultiFactorAuthAge`) | **Usually no** (checked once at the Trust Policy gate) |
| **Stops bare `AKIA...` without extra Deny policy?** | **No** (user keeps direct permissions) | **Yes** (user is stripped; MFA sits at the role entrance) |
| **Policy maintenance** | Fragile: requires explicit `Deny` + `NotAction` + `BoolIfExists` patch | Clean: MFA condition lives once in Trust Policy |
| **Native CLI auto-prompt & cache** | Typically unsupported (manual `export` or wrapper script) | Native via `~/.aws/config` (`source_profile`, `role_arn`, `mfa_serial`) |
| **Cross-account / session policy / name** | Not supported | Supported (+ role-level `Revoke active sessions`) |
| **Default / allowed duration** | IAM users: default 12 h (15 min – 36 h); Root: default 1 h (15 min – 1 h) | Default 1 h (15 min / 900 s – role max up to 12 h; role chaining capped at 1 h) |

If you tried locking down `user/admin` with `GetSessionToken` instead of stripping `AdministratorAccess`, you'd have to attach a tricky explicit `Deny` guardrail like:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllExceptListedIfNoMFA",
      "Effect": "Deny",
      "NotAction": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:GetUser",
        "iam:ListMFADevices",
        "iam:ListVirtualMFADevices",
        "iam:ResyncMFADevice",
        "sts:GetSessionToken"
      ],
      "Resource": "*",
      "Condition": {
        "BoolIfExists": {
          "aws:MultiFactorAuthPresent": "false"
        }
      }
    }
  ]
}
```
Notice the classic foot-gun: you **must** use `BoolIfExists` instead of `Bool`, because requests signed directly with long-lived `AKIA...` keys often omit `aws:MultiFactorAuthPresent` entirely (using `Bool` lets them slip straight through), and maintaining `NotAction` exclusions is easy to get wrong. *(Security note: in real accounts, do **not** simply replace `"Resource": "*"` with `user/${aws:username}` inside this `Deny` statement — that would stop denying S3, EC2, and other non-IAM resources, and `iam:ListVirtualMFADevices` requires `"Resource": "*"`. Instead, follow AWS's official self-manage MFA policy pattern using separate `Allow` statements scoped to `user/${aws:username}` and `mfa/${aws:username}` plus split `Deny` statements / `NotResource` where needed.)*

> **Console Login Note:** Signing in to the AWS Console as an IAM User or Root uses `signin.aws.amazon.com` and logs `ConsoleLogin` in CloudTrail (not `GetSessionToken`), though downstream actions behave similarly and typically retain `aws:MultiFactorAuthPresent` / `aws:MultiFactorAuthAge`. Clicking **Switch Role** in the Console invokes `sts:AssumeRole`.

**Important nuance:** `GetSessionToken` is **not** deprecated by AWS. It remains useful for three niche cases: (1) policies requiring ongoing `aws:MultiFactorAuthPresent` or `aws:MultiFactorAuthAge` checks, (2) legacy single-account transitions before splitting roles, and (3) theoretical temporary Root credentials (though best practice avoids long-lived Root access keys). Put simply:

> *"When you're still working with IAM user access keys, `AssumeRole` with MFA is the recommended mainstream approach. `GetSessionToken` isn't deprecated—it's just less common day to day and mostly reserved for special cases that need ongoing MFA checks. In modern production environments, teams typically go one step further with IAM Identity Center (SSO) or federation to avoid long-lived keys altogether."*

---

### 9.2 Other Ways to Mint Temporary `ASIA...` Credentials

`AssumeRole` and `GetSessionToken` aren't the only doors that issue temporary credentials (`ASIA...` Access Key, Secret Key, and Session Token). Depending on whether you're still using static keys:

| Entry Point / Mechanism | Common Use Case | Requires Long-Lived `AKIA...` Key? |
| :--- | :--- | :--- |
| **`sts:AssumeRoleWithWebIdentity`** | OIDC federation (GitHub Actions, EKS IRSA, web sign-in) | No |
| **`sts:AssumeRoleWithSAML`** | Enterprise SAML 2.0 (Okta, Microsoft Entra ID, ADFS) | No |
| **`sts:GetFederationToken`** | App-issued scoped temporary creds (rare for daily CLI) | Yes (IAM User / Root) |
| **IAM Identity Center (`sso:GetRoleCredentials`)** | Engineers running `aws sso login` | No |
| **Platform-vended roles** | EC2 IMDSv2, ECS Task Role, EKS Pod Identity, Lambda | No |
| **IAM Roles Anywhere** | On-prem / external servers exchanging X.509 certificates | No |

---

### 9.3 Using Terraform with an MFA-Protected Role

Terraform's `provider "aws"` `assume_role` block generally does not handle interactive MFA prompts directly. The smoothest workflow reuses your cached `admin-mfa` CLI session:

```bash
# 0. When refreshing an expired session, clear old env vars first so they don't override --profile
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION

# 1. Trigger MFA prompt once and cache (skipped automatically while cache is fresh)
aws sts get-caller-identity --profile admin-mfa

# 2. Export temporary ASIA... credentials into the current shell session
eval "$(aws configure export-credentials --profile admin-mfa --format env)"

# 3. Run Terraform normally without repeated MFA prompts
terraform plan
```

*Avoid hardcoding `profile = "admin-mfa"` inside your `provider "aws"` block when using this method*, so Terraform doesn't clash with the exported environment variables or prompt repeatedly. *(If you do set `profile = "admin-mfa"` directly in `provider "aws"`, Terraform's Go SDK typically doesn't share `~/.aws/cli/cache/` and tends to re-prompt on every run.)* Other common team options include `aws-vault exec admin-mfa -- terraform plan`, `aws sso login --profile <sso_profile>` for humans, and OIDC for CI/CD pipelines.

---

## 10. CLI Reference: Finding IAM Roles & Inspecting Policies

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

> **Tip**: If **both** lists are empty (as in Section 7 before Step 5), the role can be assumed (if the Trust Policy allows it), but has **zero** AWS resource permissions once assumed. If an inline policy name is returned, inspect its JSON document with:
> ```bash
> aws iam get-role-policy --role-name AppBackendRole --policy-name <POLICY_NAME>
> ```

---

## 11. Troubleshooting `AccessDenied` on `sts:AssumeRole` (`GetRequestAuthorizationDetails`)

When `sts:AssumeRole` fails with `AccessDenied`, it is not always obvious *which* layer blocked the call: the caller's identity policy, the role's Trust Policy (resource-based policy), an explicit `Deny` (such as `AWSRevokeOlderSessions`), an SCP, or an RCP.

Modern AWS CLI responses include an **authorization ID** and a direct IAM Console link to inspect the exact policy evaluation trace:

```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-dev \
  --profile dev-test
```
```text
aws: [ERROR]: An error occurred (AccessDenied) when calling the AssumeRole operation:
User: arn:aws:iam::123456789012:user/dev-test is not authorized to perform: sts:AssumeRole
on resource: arn:aws:iam::123456789012:role/AppBackendRole.
Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/authorization-details/<AUTH_ID>
for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: <AUTH_ID>
```

### Inspect the Exact Evaluation Trace from the CLI

Using an admin profile, pass the returned `<AUTH_ID>` to `aws iam-toolbox get-request-authorization-details` (always specify the region shown in the error URL, e.g., `us-east-1`):

```bash
aws iam-toolbox get-request-authorization-details \
  --region us-east-1 \
  --authorization-id <AUTH_ID> \
  --profile <ADMIN_PROFILE>
```

```json
{
    "evaluations": [
        {
            "action": "sts:AssumeRole",
            "resource": "arn:aws:iam::123456789012:role/AppBackendRole",
            "context": {},
            "evaluatedEffect": "IMPLICIT_DENY",
            "matchedPolicies": [
                {
                    "uri": "inline:77d41196029288f7",
                    "matchedStatements": [
                        {
                            "sid": "AllowAssumeAppBackendRole",
                            "evaluatedEffect": "ALLOW"
                        }
                    ]
                },
                {
                    "uri": "arn:aws:organizations::aws:policy/resource_control_policy/p-RCPFullAWSAccess",
                    "matchedStatements": [
                        {
                            "sid": "<Statement1>",
                            "evaluatedEffect": "ALLOW"
                        }
                    ]
                },
                {
                    "uri": "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess",
                    "matchedStatements": [
                        {
                            "sid": "<Statement1>",
                            "evaluatedEffect": "ALLOW"
                        }
                    ]
                }
            ]
        }
    ],
    "requestContext": {
        "aws:UserName": "dev-test",
        "aws:PrincipalARN": "arn:aws:iam::123456789012:user/dev-test",
        "aws:UserId": "AIDAEXAMPLE1234567890",
        "aws:PrincipalAccount": "123456789012",
        "aws:SourceIp": "203.0.113.10",
        "aws:RequestedRegion": "us-east-1",
        "aws:SecureTransport": "true",
        "sts:RoleSessionName": "test-dev"
    },
    "policies": [
        {
            "type": "IDENTITY_BASED_POLICY",
            "inline": true,
            "uri": "inline:77d41196029288f7",
            "attachedTo": [
                { "arn": "123456789012" }
            ]
        },
        {
            "type": "RESOURCE_BASED_POLICY",
            "inline": true,
            "uri": "inline:12e74316d91c66dc",
            "attachedTo": [
                { "arn": "arn:aws:iam::123456789012:role/AppBackendRole" }
            ]
        },
        {
            "type": "RESOURCE_CONTROL_POLICY",
            "inline": false,
            "uri": "arn:aws:organizations::aws:policy/resource_control_policy/p-RCPFullAWSAccess",
            "attachedTo": [
                { "arn": "arn:aws:organizations::111122223333:account/o-exampleorgid/123456789012" }
            ]
        },
        {
            "type": "SERVICE_CONTROL_POLICY",
            "inline": false,
            "uri": "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess",
            "attachedTo": [
                { "arn": "arn:aws:organizations::111122223333:account/o-exampleorgid/123456789012" }
            ]
        }
    ]
}
```

### How to Read This Output in 10 Seconds

1. **Check `evaluatedEffect`**:
   * `IMPLICIT_DENY` means **no explicit `Deny` fired** — at least one required policy layer simply failed to match and return `ALLOW`.
   * `EXPLICIT_DENY` means an explicit `Deny` statement actively blocked the request (e.g., `AWSRevokeOlderSessions`, an MFA Deny guardrail, or a restrictive SCP/RCP) and will appear directly inside `matchedPolicies`.
2. **Compare `matchedPolicies` against `policies`**:
   * In the output above, the caller's `IDENTITY_BASED_POLICY` (`AllowAssumeAppBackendRole`), the `SERVICE_CONTROL_POLICY` (`p-FullAWSAccess`), and the `RESOURCE_CONTROL_POLICY` (`p-RCPFullAWSAccess`) all matched with **`ALLOW`**.
   * However, `RESOURCE_BASED_POLICY` (`inline:12e74316d91c66dc`, attached to `AppBackendRole` — i.e., the role's **Trust Policy**) is listed under `policies` as evaluated, **yet is completely missing from `matchedPolicies`**.
3. **Root Cause & Immediate Fix**:
   * Because `sts:AssumeRole` failed to get an `ALLOW` from the role's **Trust Policy**, the problem is **not** `dev-test`'s permissions or AWS Organizations — it is `AppBackendRole`'s Trust Policy (for example: naming a different user, an orphaned `AIDA...` ID after recreating `dev-test`, missing `:root`, or an unsatisfied `Condition` such as `aws:MultiFactorAuthPresent`).
   * Inspect the Trust Policy immediately to spot the mismatch:
   ```bash
   aws iam get-role --role-name AppBackendRole --query 'Role.AssumeRolePolicyDocument'
   ```

---

## 12. From This Lab to Modern Production

Starting with `AKIA...` keys in this lab is like walking up to a hotel front desk with a metal key just to watch how the clerk issues an electronic keycard. Real-world production setups throw away the metal key and authenticate directly at the front desk:

* **Small Teams Without SSO Yet**: Keep break-glass/sandbox IAM users stripped of direct permissions and require `~/.aws/config` + `AssumeRole` + MFA (Section 8) so static keys alone grant zero access.
* **Human Engineers (Production Standard)**: Authenticate through **AWS IAM Identity Center (SSO)** using `aws sso login` or Console Role Switching (backed by SAML/SSO federation) — zero static `AKIA...` keys on laptops.
* **CI/CD & Terraform Pipelines**: Authenticate via **OIDC Federation** (`sts:AssumeRoleWithWebIdentity`), e.g., GitHub Actions OIDC trusting a specific repo and branch.
* **AWS Compute Workloads**: Receive platform-vended Roles automatically — **EC2 IMDSv2**, **EKS Pod Identity / IRSA**, and **Lambda Execution Roles**.

Even as the front-door authentication method modernizes, **the same engine runs underneath**: every path still evaluates a Role's Trust Policy + `Condition` guardrails and issues the same three temporary `ASIA...` STS credentials.

---

## 13. Summary for Certification Exams

1. **Same-Account Direct Resource Policy uses OR Logic (with caveats)**: When no explicit `Deny`, SCP, RCP, Permissions Boundary, or Session Policy blocks the call, a same-account Trust Policy that names a user directly allows `sts:AssumeRole` without a user identity policy.
2. **Account Root (`:root`) Delegation requires AND Logic (Double-Lock)**: Specifying `:root` delegates authority to the account; the caller (or their IAM Group) **must** also have an identity policy allowing `sts:AssumeRole`. Pair `:root` with `Condition` guardrails (`aws:PrincipalArn`, `aws:PrincipalOrgID`, `sts:ExternalId`, MFA in separate IAM-user statements) in production.
3. **Cross-Account `AssumeRole` ALWAYS requires AND Logic**: Even if you name a specific user cross-account, both the calling account's identity policy and the target role's trust policy must explicitly allow the request.
4. **IAM Groups cannot be Principals (and deleted Principals become `AIDA...`/`AROA...`)**: Trust Policies cannot name IAM Groups and have a default quota of 2,048 characters (excluding whitespace). Hardcoded user/role ARNs also break into orphaned unique IDs if deleted and recreated.
5. **Group Removal Blocks Future Assumes — Not Active Sessions**: Removing a user from an IAM Group stops new `sts:AssumeRole` calls, but existing `ASIA...` tokens remain valid until expiration unless you attach an explicit `Deny` conditioned on `aws:TokenIssueTime` (Revoke Active Sessions).
6. **`AssumeRole` vs. `GetSessionToken` MFA Context**: `GetSessionToken` preserves `aws:MultiFactorAuthPresent` / `aws:MultiFactorAuthAge` downstream (and enforcing it against static `AKIA...` keys requires `BoolIfExists`, not `Bool`), whereas `AssumeRole` typically validates MFA once at the Trust Policy gate and offers cleaner isolation, cross-account support, and native CLI caching.

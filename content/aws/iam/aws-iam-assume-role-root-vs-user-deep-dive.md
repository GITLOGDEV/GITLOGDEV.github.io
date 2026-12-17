---
title: "The AWS IAM AssumeRole Deep Dive: :root vs. :user/name, IAM Groups, and Resource Permissions"
date: 2026-11-22T13:30:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "STS", "IAM Groups", "Cloud Security", "Architecture"]
aliases: ["/posts/aws-iam-assume-role-root-vs-user-deep-dive/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A deep architectural breakdown and hands-on lab for AWS IAM AssumeRole mechanics: comparing ':root' vs ':user/name' in Trust Policies, Double-Lock AND logic, scaling access with IAM Groups, attaching resource permissions to roles, and instant offboarding."
---

## Official Documentation References
* [AWS IAM Policy Reference: Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* [AWS IAM User Guide: IAM Role Trust Policies and Concepts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html)
* [AWS IAM JSON Policy Elements: Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
* [AWS STS API Reference: AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

---

## 1. The Core Mystery That Trips Up Senior Engineers

Every cloud engineer preparing for AWS certifications or designing production architectures eventually runs into this bizarre scenario:

> **The Scenario:**  
> You create an IAM Role with a Trust Policy pointing directly to an IAM user:  
> `"Principal": { "AWS": "arn:aws:iam::123456789012:user/dev-alice" }`  
> Alice runs `aws sts assume-role`. It **succeeds immediately**, even though Alice has **zero permissions attached to her user account**!  
> 
> Later, you change the Trust Policy to the enterprise standard:  
> `"Principal": { "AWS": "arn:aws:iam::123456789012:root" }`  
> Alice runs the exact same command, and it fails with:  
> **`An error occurred (AccessDenied)`**!

Why did it work without any permissions the first time? Why did changing the principal to the account root break her access? And why does every production security benchmark mandate `:root` while strictly forbidding individual usernames?

Let's dive into the AWS policy evaluation engine and compare how both approaches behave in real enterprise environments.

---

## 2. The Anatomy of an IAM Role

An IAM Role is an identity with temporary credentials, governed by **two separate policies**:

```text
+--------------------------------------------------------------------------+
|                               IAM ROLE                                   |
|                                                                          |
|  1. Trust Policy (Resource-Based)      2. Permissions Policy (Identity)  |
|     "Who can wear this role?"             "What can this role do?"       |
|     Governs: sts:AssumeRole               Governs: S3, DynamoDB, EC2...   |
+--------------------------------------------------------------------------+
```

1. **The Trust Policy (Resource-Based Policy)**: Attached directly to the role. It defines which principals (AWS accounts, users, services, or federated identities) are permitted to assume it.
2. **The Permissions Policy (Identity-Based Policy)**: Attached to the role. It grants the actual AWS permissions (e.g., `s3:GetObject`) once assumed.

The dilemma comes down to **how you write the `"Principal"` element** in the Trust Policy.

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
        "AWS": "arn:aws:iam::123456789012:user/dev-alice"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

### Pattern B: Account Root in Trust Policy (The Production Standard)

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

> **Note on `:root`**: In IAM policies, specifying `"arn:aws:iam::123456789012:root"` does **not** mean the AWS Account Root User with an email and password. It is AWS's syntax for the **entire AWS Account entity**.

---

## 4. Deep Dive: The AWS Policy Evaluation Engine

Why did Pattern A work without an identity policy, while Pattern B threw `AccessDenied`?

The answer is found in the official [AWS Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-same-account):

### Same-Account Resource Policies: The "OR" Rule

When a request is made to a resource inside the **same AWS account**, AWS evaluates identity policies and resource policies using **OR logic**:

$$\text{Request Allowed} = (\text{Identity Policy Allows}) \lor (\text{Resource Policy Allows})$$

```text
                   dev-alice calls sts:AssumeRole
                                │
                                ▼
               [ Is there an Explicit Deny? ]
                       /              \
                    YES                NO
                    /                    \
            [ ACCESS DENIED ]       [ Does Role Trust Policy ]
                                    [ directly ALLOW dev-alice? ]
                                            /           \
                                         YES             NO (or delegates to :root)
                                         /                 \
                          [ ALLOWED via OR Logic! ]    [ Does dev-alice have an ]
                          (No user policy needed)      [ Identity Policy for sts? ]
                                                              /           \
                                                           YES             NO
                                                           /                 \
                                              [ ALLOWED via Double-Lock ]  [ ACCESS DENIED ]
```

* **Under Pattern A (`:user/dev-alice`)**:  
  The Trust Policy is a resource policy. Because it explicitly names `dev-alice` in the same account, the resource policy alone authorizes the request. Alice needs **no identity policy**!
* **Under Pattern B (`:root`)**:  
  The Trust Policy specifies `:root`. This does **not** name Alice; it says: *"I trust Account `123456789012` to decide who can assume me."*  
  Because the trust policy didn't grant Alice direct access, AWS checks Alice's user policies. Since she has none, the request hits AWS's **Default Deny**!

This is why Pattern B requires the **Double-Lock**:
* **Lock 1 (Role side)**: Trust Policy trusts `:root`.
* **Lock 2 (User side)**: Administrator attaches an identity policy to the user granting `sts:AssumeRole` on the target role ARN.

---

## 5. Why Pattern A is Strictly Forbidden in Production

If Pattern A works in one step, why do security teams and AWS well-architected frameworks forbid it?

| Dimension | Pattern A: Hardcoded User (`:user/dev-alice`) | Pattern B: Account Root (`:root`) |
| :--- | :--- | :--- |
| **Delegation Architecture** | Resource-centric (Role controls access) | Identity-centric (IAM Admin controls access) |
| **AWS Evaluation Logic** | Same-account **OR** logic | Enforced **AND** logic (Double-Lock) |
| **2,048-Byte Size Limit** | **Fails at scale** (max ~15–20 user ARNs) | **Never hits limit** (1 ARN forever) |
| **Employee Offboarding** | **High Risk**: Must edit every role's trust policy | **Clean & Instant**: Delete user policy or group |
| **IAM Group Support** | **Impossible** (Groups cannot be Principals) | **Full Support** (Attach policy to IAM Group) |
| **Infrastructure as Code** | High churn (editing role templates constantly) | Static role templates (define once, never touch) |

---

## 6. The Three Enterprise Realities

### Reality 1: The 2,048-Byte Hard Limit

In AWS IAM, role trust policies have a hard document size limit of **2,048 characters**. 

A typical user ARN:
```text
arn:aws:iam::123456789012:user/engineering-backend-alice
```
That is ~55 characters. Once you add 15 to 20 engineers to a trust policy, running `aws iam update-assume-role-policy` fails:
```text
LimitExceededException: Cannot exceed quota for PolicySize: 2048
```
Pattern B completely eliminates this: `:root` uses 39 characters forever, whether you have 5 engineers or 50,000.

---

### Reality 2: IAM Groups CANNOT Be Principals

You cannot do this in AWS:
```json
"Principal": {
  "AWS": "arn:aws:iam::123456789012:group/Developers"
}
```
> **AWS Constraint**: AWS IAM will throw `MalformedPolicyDocumentException`. IAM Groups cannot be used in the `Principal` element of any policy.

* With Pattern A, because you cannot use groups in the trust policy, you are forced to enumerate individual users.
* With Pattern B, you leave `:root` on the role, and attach the identity policy to the `Developers` IAM Group:
  ```json
  {
    "Effect": "Allow",
    "Action": "sts:AssumeRole",
    "Resource": "arn:aws:iam::123456789012:role/AppBackendRole"
  }
  ```
  Now, adding a developer to the group automatically grants role access without touching the role!

---

### Reality 3: The Offboarding Nightmare & Zombie Access

Imagine an enterprise with 50 microservices and 50 corresponding IAM roles.

When Alice leaves the company:
* **With Pattern A**: Security must locate and edit the trust policy of all 50 roles. If they miss one, and Alice's keys are leaked, an attacker can still assume that role (**Zombie Access**).
* **With Pattern B**: Security simply deletes Alice's IAM user (or removes her from the group). In one millisecond, Alice is permanently locked out of all 50 roles.

---

## 7. Step-by-Step Hands-On Reproduction (Sanitized)

Here is how you can verify both patterns in any AWS sandbox:

### Step 1: Create an Unprivileged User

```bash
aws iam create-user --user-name dev-alice
aws iam create-access-key --user-name dev-alice
```
Configure `dev-alice` in your AWS CLI (`~/.aws/credentials`).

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
        "AWS": "arn:aws:iam::123456789012:user/dev-alice"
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

3. Call AssumeRole as `dev-alice`:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test \
  --profile dev-alice
```
👉 **Result**: **SUCCESS!** Alice assumes the role without having any identity policies attached!

---

### Step 3: Switch to Pattern B (Production Standard)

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

2. Update the role's trust policy and verify it:
```bash
aws iam update-assume-role-policy \
  --role-name AppBackendRole \
  --policy-document file://trust-account-root.json

# Verify the Trust Policy (AssumeRolePolicyDocument) now delegates to :root
aws iam get-role \
  --role-name AppBackendRole \
  --query 'Role.AssumeRolePolicyDocument'
```

3. Call AssumeRole again as `dev-alice`:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test \
  --profile dev-alice
```
👉 **Result**: **`AccessDenied`!**  
```text
An error occurred (AccessDenied) when calling the AssumeRole operation: 
User: arn:aws:iam::123456789012:user/dev-alice is not authorized to perform: 
sts:AssumeRole on resource: arn:aws:iam::123456789012:role/AppBackendRole
```

---

### Step 4: The Admin's Extra Action (Lock 2)

To unlock the role, the administrator attaches an identity policy to `dev-alice`:

1. Create `user-assume-policy.json`:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAliceToAssumeAppBackendRole",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::123456789012:role/AppBackendRole"
    }
  ]
}
```
*(Notice: No `"Principal"` element in this JSON! Identity policies implicitly apply to whoever they are attached to).*

2. Attach it to `dev-alice`:
```bash
aws iam put-user-policy \
  --user-name dev-alice \
  --policy-name AllowAssumeAppBackendRole \
  --policy-document file://user-assume-policy.json
```

3. Call AssumeRole as `dev-alice` once more:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-alice \
  --profile dev-alice
```
👉 **Result**: **SUCCESS!**
```json
{
    "Credentials": {
        "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "SessionToken": "IQoJb3JpZ2luX2VjE...",
        "Expiration": "2026-11-22T14:30:00Z"
    },
    "AssumedRoleUser": {
        "AssumedRoleId": "AROA1234567890EXAMPLE:test-alice",
        "Arn": "arn:aws:sts::123456789012:assumed-role/AppBackendRole/test-alice"
    }
}
```

---

### Step 5: Attach Resource Permissions to the Role (S3 Example)

Passing `sts:AssumeRole` only gets you through the gate — right now `AppBackendRole` has a **Trust Policy** (`:root`) but **no Permissions Policy**, so even after assuming the role, you cannot touch S3 or any other AWS resource.

Remember the separation of responsibilities:
* **IAM User / IAM Group**: Holds **only** the `sts:AssumeRole` permission (the key to enter the gate).
* **IAM Role (`AppBackendRole`)**: Holds **both** the Trust Policy (`:root`) and the actual AWS resource permissions (what you are allowed to do once inside).

1. Attach a permissions policy (e.g., `AmazonS3ReadOnlyAccess`) to `AppBackendRole`:
```bash
aws iam attach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
```

2. Verify `dev-alice` **cannot** access S3 directly using her permanent user keys:
```bash
aws s3 ls --profile dev-alice
```
👉 **Result**: **`AccessDenied`** — Alice has zero S3 permissions on her user account.

3. Export the temporary `ASIA...` STS credentials returned in Step 4 and verify S3 access works **through the assumed role**:
```bash
export AWS_ACCESS_KEY_ID="ASIAIOSFODNN7EXAMPLE"
export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
export AWS_SESSION_TOKEN="IQoJb3JpZ2luX2VjE..."

aws sts get-caller-identity
aws s3 ls
```
👉 **Result**: **SUCCESS!** `get-caller-identity` shows `arn:aws:sts::123456789012:assumed-role/AppBackendRole/test-alice`, and `aws s3 ls` returns your bucket list using the role's `AmazonS3ReadOnlyAccess` permission!

*(Reset those temporary shell variables before continuing: `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.)*

---

### Step 6: Scale with an IAM Group (`BackendTeam`) Instead of Per-User Policies

Attaching `AllowAssumeAppBackendRole` directly to `dev-alice` works for one person, but does not scale across a team. Instead, move that single policy onto an **IAM Group**:

```text
  [dev-alice (AKIA... keys)] ──┐
                                ├──▶ [Group: BackendTeam] ──(sts:AssumeRole)──▶ [Role: AppBackendRole]
  [dev-bob   (AKIA... keys)] ──┘      (holds AllowAssumeAppBackendRole)         ├─ Trust: :root
                                                                                └─ Perms: AmazonS3ReadOnlyAccess
```

> **Key Distinction**: An IAM Group has **no credentials/keys** of its own and cannot log in or call `sts:AssumeRole` by itself. Instead, each user (`dev-alice`, `dev-bob`) inherits the `sts:AssumeRole` policy from the group and calls STS with their **own** user keys to receive their **own** temporary `ASIA...` session credentials.

1. Create the `BackendTeam` group and attach `AllowAssumeAppBackendRole` (the same `user-assume-policy.json` from Step 4) to the **Group**:
```bash
aws iam create-group --group-name BackendTeam

aws iam put-group-policy \
  --group-name BackendTeam \
  --policy-name AllowAssumeAppBackendRole \
  --policy-document file://user-assume-policy.json
```

2. Remove the direct inline policy from `dev-alice` so she relies exclusively on group membership:
```bash
aws iam delete-user-policy \
  --user-name dev-alice \
  --policy-name AllowAssumeAppBackendRole
```

3. Create a second unprivileged user `dev-bob` (with his own `AKIA...` access keys and **zero** attached policies), then add both users to `BackendTeam`:
```bash
aws iam create-user --user-name dev-bob
aws iam create-access-key --user-name dev-bob
# Configure [dev-bob] in ~/.aws/credentials

aws iam add-user-to-group --group-name BackendTeam --user-name dev-alice
aws iam add-user-to-group --group-name BackendTeam --user-name dev-bob
```

4. Test `dev-bob`:
```bash
# Direct S3 access still fails
aws s3 ls --profile dev-bob
# 👉 Result: AccessDenied

# Assuming AppBackendRole succeeds via BackendTeam group membership!
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-bob \
  --profile dev-bob
```
👉 **Result**: **SUCCESS!** Both `dev-alice` and `dev-bob` receive temporary `ASIA...` credentials for `AppBackendRole` and inherit `AmazonS3ReadOnlyAccess` — and **we never touched `AppBackendRole` or created a second role/policy**.

---

### Step 7: Instant Offboarding (Zero Changes to the Role)

When `dev-alice` leaves the team, you do **not** edit `AppBackendRole` or its `:root` trust policy. You simply remove her from `BackendTeam`:

```bash
aws iam remove-user-from-group \
  --group-name BackendTeam \
  --user-name dev-alice
```

Now test both users again:
```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-alice \
  --profile dev-alice
```
👉 **Result for `dev-alice`**: **`AccessDenied`** immediately!

```bash
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/AppBackendRole \
  --role-session-name test-bob \
  --profile dev-bob
```
👉 **Result for `dev-bob`**: Still **SUCCESS!**

---

### Step 8: Sandbox Cleanup

When finished testing, tear down the lab resources in reverse dependency order:

```bash
aws iam remove-user-from-group --group-name BackendTeam --user-name dev-bob
aws iam delete-group-policy --group-name BackendTeam --policy-name AllowAssumeAppBackendRole
aws iam delete-group --group-name BackendTeam

aws iam detach-role-policy \
  --role-name AppBackendRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
aws iam delete-role --role-name AppBackendRole

# Delete access keys (replace <ACCESS_KEY_ID> with each user's AKIA... key ID), then delete users
aws iam delete-access-key --user-name dev-alice --access-key-id <ALICE_ACCESS_KEY_ID>
aws iam delete-access-key --user-name dev-bob --access-key-id <BOB_ACCESS_KEY_ID>
aws iam delete-user --user-name dev-alice
aws iam delete-user --user-name dev-bob
```

---

## 8. CLI Reference: Finding IAM Roles & Inspecting Policies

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
    "Arn": "arn:aws:iam::123456789012:user/dev-alice"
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
                "AWS": "arn:aws:iam::123456789012:user/dev-alice"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
```

### 4. Inspect the Permissions Policies ("What can this role do?")

AWS IAM stores **Managed Policies** (AWS-managed or customer-managed) and **Inline Policies** separately. Always check **both** when verifying what a role is allowed to do:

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

## 9. Summary for Certification Exams

1. **Same-Account Resource Policy uses OR Logic**: If the trust policy names the user directly, no user policy is needed.
2. **Account Root Delegation requires AND Logic (Double Lock)**: Specifying `:root` delegates power to the account admin; the user (or their IAM Group) **must** have an identity policy allowing `sts:AssumeRole`.
3. **Cross-Account Access ALWAYS requires AND Logic**: Even if you name the specific user cross-account, both accounts must explicitly grant permission.
4. **IAM Groups cannot be Principals (and hold no keys)**: Trust policies cannot name groups. Always delegate to `:root`, attach `sts:AssumeRole` to an IAM Group, keep actual AWS resource permissions (e.g., S3) on the Role, and add/remove users from the group to onboard or offboard instantaneously.

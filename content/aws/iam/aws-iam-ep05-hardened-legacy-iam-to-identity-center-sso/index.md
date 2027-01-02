---
title: "AWS IAM EP05 | From Hardened Legacy IAM to IAM Identity Center (SSO): Modern Human Access in Production"
date: 2027-01-01T12:00:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "IAM Identity Center", "AWS SSO", "MFA", "STS", "AWS Organizations", "SCP", "Cloud Security", "DevOps"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Episode 5 of the AWS IAM series: hardening legacy single-account IAM setups to their security ceiling, why modern teams still migrate from static keys + MFA to AWS IAM Identity Center (SSO), how Permission Sets and Portal MFA work under the hood, what SSO does and does not solve, and 4 hands-on CLI labs."
---

## Official Documentation & Series Links
* **Previous Episode:** [AWS IAM EP04 | The 4 Guardrails (Permissions Boundary, Session Policy, SCP & RCP) and the Complete Evaluation Funnel](/aws/iam/aws-iam-ep04-guardrails-permissions-boundary-session-policy-scp-rcp/)
* [AWS IAM Identity Center User Guide: What is IAM Identity Center?](https://docs.aws.amazon.com/singlesignon/latest/userguide/what-is.html)
* [AWS IAM Identity Center User Guide: Permission sets](https://docs.aws.amazon.com/singlesignon/latest/userguide/permissionsetsconcept.html)
* [AWS CLI User Guide: Configure the AWS CLI to use AWS IAM Identity Center](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)
* [AWS Security Best Practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

---

## 1. Quick Recap (EP01–EP04) & Framing the "Legacy Entry Point"

Across **EP01 through EP04**, we built the complete mental model of how AWS IAM evaluates access:

* **EP01–EP02 (The Core Engine):** How IAM Roles split into a **Trust Policy** ("who can enter") and a **Permissions Policy** ("what you can do"), how `sts:AssumeRole` mints short-lived `ASIA...` credentials, why `:root` enforces the **Double-Lock (`AND`)**, how to harden `AdminRole` with MFA, and how to kill in-flight sessions with `aws:TokenIssueTime`.
* **EP03–EP04 (Grantors & Guardrails):** The two policy types that **grant** permissions (**Identity-based** vs. **Resource-based**), the four **guardrails** that only set ceilings (**Permissions Boundary**, **Session Policy**, **SCP**, **RCP**), and the complete Policy Evaluation Logic.

Before we introduce **AWS IAM Identity Center (SSO)**, let's clear up one important misconception: **nothing we learned in EP01–EP04 is outdated.**

> **Entry Point vs. Core Engine:**
> In EP01–EP04, we used IAM Users with static `AKIA...` keys as a **legacy entry point** so you could reproduce every lab in a single sandbox account. The underlying engine—**Roles, STS temporary credentials, Customer Managed Policies, and Guardrails**—never gets old. Even when you move to IAM Identity Center (SSO) or CI/CD OIDC, the exact same engine runs underneath.

EP05 answers the final question for human access: **In real production environments, how should engineers actually walk through the front door?**

---

## 2. Real-World Production: Hardening a Legacy Single-Account Setup

Many cloud tutorials open with *"Never use IAM Users; split into 10 AWS accounts and deploy SSO on day one."* That advice ignores a massive slice of the real world.

Countless **small teams (under 10–15 engineers)** and **long-running legacy single-account environments** (5–10 years old, with tightly coupled databases, S3 buckets, and hardcoded ARNs) cannot safely split into multi-account architectures overnight. AWS does not force them to migrate either.

If you are maintaining a small team or a **legacy single-account setup**, here is the **4-part security ceiling** you should enforce in place:

1. **The 3-Part Front-Door Lock (Zero-Privilege User + Role + MFA Trust Policy)**
   * Strip **all** business permissions from IAM Users—leave only `sts:AssumeRole`.
   * Move all business permissions into IAM Roles accessed via STS temporary `ASIA...` credentials.
   * Enforce `"aws:MultiFactorAuthPresent": "true"` inside the **Trust Policy** of every human-facing role.
   * *Crucial distinction:* Putting `mfa_serial` in your local `~/.aws/config` is only client-side convenience so the CLI prompts *you* for a code. An attacker who steals your `AKIA...` keys will not use your `mfa_serial` config. What actually blocks them is the **server-side double lock**: zero permissions on the user + mandatory MFA in the Role's Trust Policy.
2. **Decouple People from Permissions**
   * Use **IAM Groups** strictly to control *"who can knock on which door"* (`sts:AssumeRole`).
   * Use **Customer Managed Policies** as the Permissions Policies on separate roles (`ReadOnlyRole`, `DevRole`, `AdminRole`) to keep blast radius small.
3. **Lock Down Audit Trails & Keep an Emergency Brake**
   * Enforce `sts:RoleSessionName` equals `${aws:username}` in the Trust Policy so CloudTrail always logs who assumed the role.
   * Know how to run **Revoke active sessions** (`aws:TokenIssueTime`) when an `ASIA...` cache leaks, and keep an isolated, MFA-protected **break-glass** account for emergencies.
4. **Pro Move: Add Org-Level Guardrails Without Splitting Workloads**
   * Even if you never split your legacy account, you can wrap it as a **Member Account** under a clean, empty **Management Account** with **AWS Organizations**. Without touching a single legacy app or IAM Role, you immediately unlock **SCPs and RCPs** to lock down regions, deny member-account Root usage, and enforce HTTPS-only on S3.

---

## 3. The Turning Point: If Static Keys + MFA Already Block Attackers, Why Move to SSO?

Wait a second. If you harden a legacy setup properly—stripping `user/admin` and `user/dev-test` to zero permissions and enforcing MFA on every human role's Trust Policy—then even if an attacker steals **every single `AKIA...` key on your laptop**, they still hit `AccessDenied` on S3, EC2, and `sts:AssumeRole` (at most, they can run a harmless `sts:GetCallerIdentity`).

So why do modern teams—and even growing single-account teams—still move to **AWS IAM Identity Center (SSO)**?

Not because a perfectly hardened `AssumeRole + MFA` setup is "broken," but because of **three operational realities that eventually break human discipline**:

> **Wait—why do companies use multiple AWS accounts in the first place?**  
> Two main reasons:
> 1. **Isolate permissions & limit blast radius:** Keeping Dev, Staging, and Prod in separate accounts ensures a mistake or breach in Dev can never touch Prod.
> 2. **Avoid hitting per-account API rate limits & quotas:** Many AWS service quotas and API rate limits are enforced per account, so splitting workloads prevents a bug in Dev from throttling Prod.

1. **Human Error at Scale:** Keeping 2 users in 1 account 100% locked down is easy. Managing 50 engineers across 20 accounts by hand guarantees someone eventually forgets to strip a direct policy, leaves a bypass in an S3 bucket policy, or forgets to enforce MFA on a newly created role.
2. **Compliance Overhead of Long-Lived Keys:** Even if an `AKIA...` key can only call `sts:AssumeRole`, security audits (SOC 2, ISO 27001) and tools like AWS Security Hub still flag long-lived static Access Keys and force your team to rotate them on a schedule.
3. **Daily Workflow Friction Forces Engineers to Bypass Security:** With `AssumeRole + MFA`, a 1-hour CLI session re-prompts for a 6-digit TOTP code roughly every ~45 minutes. Worse, tools like **Terraform** do not natively share `~/.aws/cli/cache/`, forcing engineers to wrap every command with `aws configure export-credentials` or `aws-vault`. When security hurts too much, people stretch sessions to 12 hours or secretly create un-MFA'd keys.

**IAM Identity Center (SSO)** solves all three: zero static `AKIA...` keys on disk, centralized onboarding/offboarding across every account, and one smooth browser login shared cleanly by both the AWS CLI and Terraform.

---

## 4. Under the Hood: How AWS IAM Identity Center (SSO) Works

First, clear up the naming confusion: **AWS SSO and AWS IAM Identity Center are the exact same service** (AWS renamed AWS SSO to IAM Identity Center, and the service itself is free).

Here are the **4 architectural details** that matter most in production:

### 1. It Is a Regional Service (Not Global Like IAM)
Classic IAM is global, but **IAM Identity Center is Regional**. You enable one organization instance in a single home Region (for example, `us-east-1`), and that instance provisions access across all accounts and regions in your AWS Organization.

### 2. The 3-Way Assignment Model (`Group` + `Permission Set` + `Account`)
Unlike classic IAM Groups, **SSO Groups cannot have policies attached to them**. An SSO Group is purely a directory of people (ideally synced automatically from Okta, Microsoft Entra ID, or Google Workspace via SCIM).

Access is granted by linking three objects together:

```text
  [SSO User / Group]   +   [Permission Set]   +   [AWS Account]
    (Who they are)         (What they can do)      (Where they work)
          │                        │                      │
          └────────────────────────┴──────────────────────┘
                                   │
                                   ▼
   Auto-provisions an IAM Role inside the target AWS Account:
   arn:aws:iam::222233334444:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_...
```

* The exact same `DevTeam` group can be assigned `AdministratorAccess` in your **Dev** account and `ReadOnlyAccess` in your **Prod** account.
* **Permission Set ≠ SCP:** A **Permission Set** is a **Grantor** (it deploys an IAM Role with permissions into the target account). An **SCP** is an outer **Ceiling** attached in AWS Organizations.

### 3. Portal-Level MFA — and the Classic Policy Pitfall

Does SSO still require MFA? **Yes—and in production it is mandatory.**

The difference is *where* MFA lives:

* **Legacy `AssumeRole + MFA`:** MFA is checked at every role entrance, prompting for a 6-digit code in the terminal every time the role cache expires.
* **IAM Identity Center (SSO):** MFA is checked **once at the front door** (the AWS Access Portal or your corporate IdP—supporting **Passkeys, Touch ID, and YubiKeys**). After `aws sso login` succeeds, the CLI silently exchanges your SSO token for short-lived `ASIA...` credentials across all your assigned accounts and roles without re-prompting in the terminal.

> **Production Pitfall: Do NOT Apply `aws:MultiFactorAuthPresent` to SSO Roles**
> Because SSO verifies MFA at the Identity Provider (IdP) login gate rather than passing an IAM User TOTP code to STS, temporary credentials issued for `AWSReservedSSO_*` roles typically do **not** carry `aws:MultiFactorAuthPresent: "true"`. Never attach a policy requiring `aws:MultiFactorAuthPresent: "true"` to an SSO Permission Set or SCP targeting SSO users—you will lock out users who already completed MFA.

### 4. Automatic, Tamper-Proof CloudTrail Attribution

With classic `sts:AssumeRole`, users can pass any arbitrary `--role-session-name` unless you lock it down with a Trust Policy condition. IAM Identity Center automatically injects the user's real directory username/email into `RoleSessionName` (e.g., `AWSReservedSSO_AdministratorAccess_.../alice`), making CloudTrail forensics clean out of the box.

---

## 5. Drawing the Line: What SSO Solves vs. What It Does NOT Solve

Upgrading to SSO eliminates static keys, **not** the rest of your IAM security architecture. Keep the boundary crystal clear:

| Risk / Operational Pain Point | Hardened Legacy (`IAM User + AssumeRole + MFA`) | IAM Identity Center (SSO) |
| --- | --- | --- |
| **Long-lived `AKIA...` keys on laptops & compliance rotation** | Still exists; requires rotation & audit tracking | **Eliminated** (short-lived `ASIA...` tokens only) |
| **Multi-account onboarding/offboarding & CLI/Terraform workflow** | Painful at scale; frequent 6-digit MFA prompts | **Solved** (centralized portal + seamless CLI/Terraform cache) |
| **Stolen in-flight `ASIA...` cache (compromised laptop)** | Removing user from group doesn't kill active tokens; requires session revocation | **Same risk** — removing SSO assignment blocks future logins/refreshes, not already-minted `ASIA...` tokens until expiry or revocation |
| **Human mistakes / blast radius after login (`rm` / delete DB)** | Controlled via least-privilege Roles + Guardrails | **Same risk** — still requires least-privilege Permission Sets + SCP / RCP guardrails |

---

## 6. Hands-On Labs: IAM Identity Center End-to-End

All 4 labs below use an **AWS Organizations** setup with a **Management Account (`111122223333`)** and a **Member Account (`222233334444`)**, with IAM Identity Center enabled in `us-east-1`. Replace the placeholder Account IDs and `sso_start_url` with your own values.

*(Note: Never expose your real `sso_start_url`, Account IDs, or personal email in screenshots, screen recordings, or Git repositories.)*

---

### Lab 1: Complete the 3-Way Binding via AWS CLI

Once IAM Identity Center is enabled in your home Region (e.g., `us-east-1`) with Portal MFA enforced (**Settings → Authentication → Multi-factor authentication → Every time they sign in**), you can create the user, group, Permission Sets, and member-account assignments entirely via the AWS CLI from your **Management Account (`111122223333`)**.

> **One AWS CLI Limitation to Know Up Front:**
> `aws identitystore create-user` creates the user successfully, but AWS does **not** expose a CLI/API to set the initial password or send the invitation email. After creating a new user via CLI, either click **Reset password** once in the Console to activate it, or skip `create-user` and reuse an existing activated SSO user ID via `aws identitystore list-users`.

#### 1.0 Set Variables & Look Up Your Identity Center Instance

```bash
MGMT_PROFILE="mgmt-admin"          # Admin profile for Management Account 111122223333
SSO_REGION="us-east-1"             # Home Region where IAM Identity Center is enabled
MEMBER_ACCOUNT_ID="222233334444"   # Target Member Account ID

# Automatically fetch InstanceArn and IdentityStoreId
read -r INSTANCE_ARN IDENTITY_STORE_ID <<< "$(aws sso-admin list-instances \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'Instances[0].[InstanceArn,IdentityStoreId]' \
  --output text)"

echo "INSTANCE_ARN=${INSTANCE_ARN}"
echo "IDENTITY_STORE_ID=${IDENTITY_STORE_ID}"
```

*Verify:* The terminal prints an `arn:aws:sso:::instance/ssoins-...` ARN and a `d-...` Identity Store ID.

#### 1.1 Create an SSO User (or Reuse an Existing One)

```bash
USER_ID=$(aws identitystore create-user \
  --identity-store-id "${IDENTITY_STORE_ID}" \
  --user-name "alice" \
  --display-name "Alice Dev" \
  --name '{"GivenName":"Alice","FamilyName":"Dev"}' \
  --emails '[{"Value":"alice@example.com","Type":"work","Primary":true}]' \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'UserId' \
  --output text)

echo "Created USER_ID=${USER_ID}"
```

*(To stay 100% in the terminal and reuse an already-activated user instead of resetting a password in the Console, list existing users and assign the desired ID to `USER_ID`:)*

```bash
aws identitystore list-users \
  --identity-store-id "${IDENTITY_STORE_ID}" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'Users[*].[UserName,UserId]' \
  --output table
```

#### 1.2 Create the `DevTeam` Group & Add the User

```bash
GROUP_ID=$(aws identitystore create-group \
  --identity-store-id "${IDENTITY_STORE_ID}" \
  --display-name "DevTeam" \
  --description "EP05 SSO Lab Group" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'GroupId' \
  --output text)

aws identitystore create-group-membership \
  --identity-store-id "${IDENTITY_STORE_ID}" \
  --group-id "${GROUP_ID}" \
  --member-id "{\"UserId\":\"${USER_ID}\"}" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"

echo "GROUP_ID=${GROUP_ID}"
```

#### 1.3 Create Two Permission Sets & Attach Managed Policies

We name them `Ep05ReadOnly` and `Ep05Admin` to avoid colliding with any existing `AdministratorAccess` Permission Set in your organization:

```bash
# 1) Create Ep05ReadOnly (4-hour session: PT4H) and attach ReadOnlyAccess
PS_RO_ARN=$(aws sso-admin create-permission-set \
  --instance-arn "${INSTANCE_ARN}" \
  --name "Ep05ReadOnly" \
  --description "EP05 Read-only access" \
  --session-duration "PT4H" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'PermissionSet.PermissionSetArn' \
  --output text)

aws sso-admin attach-managed-policy-to-permission-set \
  --instance-arn "${INSTANCE_ARN}" \
  --permission-set-arn "${PS_RO_ARN}" \
  --managed-policy-arn "arn:aws:iam::aws:policy/ReadOnlyAccess" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"

# 2) Create Ep05Admin (4-hour session: PT4H) and attach AdministratorAccess
PS_ADMIN_ARN=$(aws sso-admin create-permission-set \
  --instance-arn "${INSTANCE_ARN}" \
  --name "Ep05Admin" \
  --description "EP05 Admin access" \
  --session-duration "PT4H" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'PermissionSet.PermissionSetArn' \
  --output text)

aws sso-admin attach-managed-policy-to-permission-set \
  --instance-arn "${INSTANCE_ARN}" \
  --permission-set-arn "${PS_ADMIN_ARN}" \
  --managed-policy-arn "arn:aws:iam::aws:policy/AdministratorAccess" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"
```

#### 1.4 Complete the 3-Way Binding (`DevTeam` + Permission Sets + Member Account)

Running `create-account-assignment` triggers AWS to automatically provision the corresponding `AWSReservedSSO_Ep05...` IAM Roles inside Member Account `222233334444`:

```bash
# Assign Ep05ReadOnly
aws sso-admin create-account-assignment \
  --instance-arn "${INSTANCE_ARN}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --target-type AWS_ACCOUNT \
  --permission-set-arn "${PS_RO_ARN}" \
  --principal-type GROUP \
  --principal-id "${GROUP_ID}" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"

# Assign Ep05Admin
aws sso-admin create-account-assignment \
  --instance-arn "${INSTANCE_ARN}" \
  --target-id "${MEMBER_ACCOUNT_ID}" \
  --target-type AWS_ACCOUNT \
  --permission-set-arn "${PS_ADMIN_ARN}" \
  --principal-type GROUP \
  --principal-id "${GROUP_ID}" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"
```

#### 1.5 Verify the Assignment (~15 Seconds)

```bash
sleep 15

aws sso-admin list-account-assignments \
  --instance-arn "${INSTANCE_ARN}" \
  --account-id "${MEMBER_ACCOUNT_ID}" \
  --permission-set-arn "${PS_RO_ARN}" \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}"
```

*Verify:* The returned `AccountAssignments` array shows `PrincipalType: GROUP` with your `GROUP_ID`, confirming the backing IAM Role has been provisioned inside the member account.

---

### Lab 2: Zero Static Keys — Seamless Terminal Login with `aws sso login`

Now wire your local AWS CLI v2 to IAM Identity Center using the modern `sso-session` workflow.

#### 2.1 Get Your Exact `sso_start_url` & Configure Your First SSO Profile (`sso-ro`)

Before running `aws configure sso`, grab your **AWS access portal URL** (`sso_start_url`):

* **Via CLI (works when using the default `d-xxxxxxxxxx` URL):**

```bash
aws sso-admin list-instances \
  --region "${SSO_REGION}" \
  --profile "${MGMT_PROFILE}" \
  --query 'Instances[0].IdentityStoreId' \
  --output text | awk '{print "https://" $1 ".awsapps.com/start"}'
```

*Expected output (default organization instance):* `https://d-xxxxxxxxxx.awsapps.com/start`

> **Tip (Custom Subdomain or Non-`d-` ID):**
> There is no public AWS CLI command that returns a customized `awsapps.com` portal alias directly. If you set a custom subdomain—or if `IdentityStoreId` returns a UUID instead of `d-xxxxxxxxxx`—copy the exact **AWS access portal URL** from the Console: **IAM Identity Center → Dashboard → Settings summary**.

Now configure your first SSO profile:

```bash
aws configure sso
```

Follow the interactive prompts:

* **SSO session name:** `my-org`
* **SSO start URL:** `https://d-xxxxxxxxxx.awsapps.com/start`
* **SSO region:** `us-east-1`
* **SSO registration scopes:** `sso:account:access` *(press Enter for default)*
* Your browser opens automatically → sign in as `alice` and complete **Portal MFA** → click **Allow**.
* Back in the terminal, select Account **`222233334444`** → select Role **`Ep05ReadOnly`** → default region **`us-east-1`** → profile name **`sso-ro`**.

#### 2.2 Add a Second Profile (`sso-admin`) Sharing the Same SSO Session

Open `~/.aws/config` and add `[profile sso-admin]` pointing to the same `sso_session = my-org`:

```ini
[sso-session my-org]
sso_start_url = https://d-xxxxxxxxxx.awsapps.com/start
sso_region = us-east-1
sso_registration_scopes = sso:account:access

[profile sso-ro]
sso_session = my-org
sso_account_id = 222233334444
sso_role_name = Ep05ReadOnly
region = us-east-1

[profile sso-admin]
sso_session = my-org
sso_account_id = 222233334444
sso_role_name = Ep05Admin
region = us-east-1
```

#### 2.3 Verify Identity, Zero `AKIA...` Keys, and Instant Role Switching

```bash
# 1. Confirm neither sso-ro nor sso-admin has static keys in ~/.aws/credentials
grep -E '^\[sso-' ~/.aws/credentials || echo "Confirmed: ZERO static AKIA keys for SSO profiles!"

# 2. Check identity under sso-ro (no MFA prompt in terminal!)
aws sts get-caller-identity --profile sso-ro

# 3. Switch instantly to sso-admin using the exact same SSO login session
aws sts get-caller-identity --profile sso-admin
```

**Expected Output (`sso-admin`):**

```json
{
    "UserId": "AROA1234567890EXAMPLE:alice",
    "Account": "222233334444",
    "Arn": "arn:aws:sts::222233334444:assumed-role/AWSReservedSSO_Ep05Admin_0123456789abcdef/alice"
}
```

Look closely at that ARN:

* No `user/alice` anywhere—you are operating as an **assumed role** (`arn:aws:sts::...`).
* The session name at the end is automatically **`/alice`**, written by Identity Center for clean CloudTrail auditing.
* When your session eventually expires, a single `aws sso login --sso-session my-org` refreshes **every** profile linked to `my-org`—and Terraform (`AWS_PROFILE=sso-admin terraform plan`) reuses the SSO cache automatically with no wrapper scripts.

---

### Lab 3: Unmasking the Engine — Inspecting `AWSReservedSSO` Roles

Let's prove that IAM Identity Center isn't magic—it runs on the exact same IAM Role + Trust Policy + Managed Policy engine from EP01–EP04.

```bash
# 1. List the auto-provisioned SSO roles inside Member Account 222233334444
aws iam list-roles \
  --path-prefix /aws-reserved/sso.amazonaws.com/ \
  --profile sso-admin \
  --query 'Roles[*].[RoleName,Path]' \
  --output table
```

Copy the exact `AWSReservedSSO_Ep05Admin_...` role name from the output and inspect both halves of its anatomy:

```bash
SSO_ADMIN_ROLE="<AWSReservedSSO_Ep05Admin_0123456789abcdef>"

# 2. Inspect its Trust Policy (Notice: sts:AssumeRoleWithSAML + sts:TagSession, NOT an IAM User!)
aws iam get-role \
  --role-name "${SSO_ADMIN_ROLE}" \
  --profile sso-admin \
  --query 'Role.AssumeRolePolicyDocument'

# 3. Inspect its Permissions Policy (Notice: standard AWS Managed AdministratorAccess!)
aws iam list-attached-role-policies \
  --role-name "${SSO_ADMIN_ROLE}" \
  --profile sso-admin
```

**Expected Trust Policy (Sanitized):**

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Federated": "arn:aws:iam::222233334444:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
            },
            "Action": [
                "sts:AssumeRoleWithSAML",
                "sts:TagSession"
            ],
            "Condition": {
                "StringEquals": {
                    "SAML:aud": "https://signin.aws.amazon.com/saml"
                }
            }
        }
    ]
}
```

Everything clicks together: Identity Center created a SAML provider in the member account, created a reserved IAM Role trusting that SAML provider via `sts:AssumeRoleWithSAML`, and attached `AdministratorAccess` as its Permissions Policy.

---

### Lab 4: The Finale Collision — `sso-admin` Hits an Organizations SCP

This final test proves two critical production rules at once: **Permission Set ≠ SCP**, and **moving to SSO still requires outer guardrails**.

Assuming you have an Organizations SCP attached to Member Account `222233334444` (for example, the **Region Restriction** SCP locking operations to `us-east-1` or the **Protect Audit** SCP denying `cloudtrail:DeleteTrail` from EP04):

```bash
# 1. Inside allowed region (us-east-1) -> SUCCEEDS
aws ec2 describe-regions --region us-east-1 --profile sso-admin --query 'Regions[0].RegionName'

# 2. Outside allowed region (eu-west-1) -> BLOCKED by SCP despite AdministratorAccess!
aws ec2 describe-instances --region eu-west-1 --profile sso-admin

# (Alternative zero-risk test if using the Audit-Protection SCP from EP04:)
# aws cloudtrail delete-trail --name dummy-test-trail --profile sso-admin
```

**Expected Output:**

```text
An error occurred (UnauthorizedOperation) when calling the DescribeInstances operation: User: arn:aws:sts::222233334444:assumed-role/AWSReservedSSO_Ep05Admin_0123456789abcdef/alice is not authorized to perform: ec2:DescribeInstances because no service control policy allows the ec2:DescribeInstances action
```

*(Or `...with an explicit deny in a service control policy` when using a Deny-based SCP like `DenyAllOutsideUSEast1` or `ProtectAuditAndOrganization`.)*

Even an SSO Administrator with `AdministratorAccess` cannot step outside your Organizations SCP.

---

### Cleanup & The Break-Glass Reminder

When you finish testing in a sandbox:

* Run `aws sso logout` to clear local SSO tokens in `~/.aws/sso/cache/`.
* Remove test assignments or test users in IAM Identity Center if you no longer need them.
* **Production Break-Glass Rule:** Even after migrating your entire engineering team to IAM Identity Center (SSO) and deleting day-to-day IAM Users, **always keep one tightly controlled, MFA-hardened break-glass recovery path** that does not depend on your external IdP or SSO portal—so an IdP outage never locks you out of AWS during an incident.

---

## 7. Summary & What's Next in EP06

1. **Same engine, better front door:** EP01–EP04 taught you the core engine (Roles, STS, Managed Policies, Guardrails). EP05 upgraded the human front door from static `AKIA...` keys to **IAM Identity Center (SSO)**.
2. **When to use which:**
   * **Single-account small team (under 5–10 people) or break-glass recovery:** Zero-privilege IAM User + `AssumeRole` + MFA Trust Policy is a rock-solid security ceiling.
   * **Multi-account organizations, growing teams, or compliance environments:** Move straight to **IAM Identity Center (SSO)**.
3. **Know the boundaries:** SSO eliminates static keys and fixes multi-account daily workflow, but it does **not** replace least-privilege Permission Sets, session revocation awareness, or Organizations SCP/RCP guardrails—and never apply `aws:MultiFactorAuthPresent` conditions to SSO roles.

**Human Access Complete!** We have now eliminated long-lived static `AKIA...` keys for **humans**. But SSO only handles people—what about **machines, CI/CD pipelines, and compute workloads**? In **EP06**, we finish off the last static keys in AWS with **GitHub Actions OIDC, EC2 IMDSv2, and EKS Pod Identity**.

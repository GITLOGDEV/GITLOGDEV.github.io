---
title: "AWS IAM Identity Center (SSO) & Cross-Account Access: Complete Server-Side Setup and Client CLI Guide"
date: 2026-11-18T14:45:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "SSO", "Identity Center", "Cloud Security"]
aliases: ["/posts/aws-iam-identity-center-sso-and-cross-account-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A production-grade guide covering AWS IAM Identity Center (SSO) architecture, server-side multi-account permission setup, AWS CLI client configuration using device codes, and cross-account role jumping."
---

## 1. Architectural Overview

Managing static IAM user access keys across multiple AWS accounts creates operational friction, key rotation overhead, and security exposure. Modern cloud governance centralizes workforce identity into an **Identity Hub** using **AWS IAM Identity Center (formerly AWS SSO)** and delegates workload access to target accounts via **IAM Cross-Account Roles**.

```text
┌────────────────────────────────────────────────────────┐
│             IDENTITY HUB (Account 1: 111122223333)     │
│  • IAM Identity Center (AWS SSO Portal)                │
│  • Central User Directory (e.g., devops-user@example.com)│
│  • Multi-Account Permission Sets (AdministratorAccess) │
└───────────────────────────┬────────────────────────────┘
                            │
                            │ sts:AssumeRole (CLI Profile Chaining)
                            ▼
┌────────────────────────────────────────────────────────┐
│         WORKLOAD ACCOUNT (Account 2: 222233334444)     │
│  • Cross-Account IAM Role: DevOpsCrossAccountAdminRole │
│  • Trust Policy: Trusts Hub Account & SSO Roles        │
│  • Scope: EKS Clusters, VPC Networking, Workloads      │
└────────────────────────────────────────────────────────┘
```

In this architecture:
1. **Account 1** acts as the centralized authentication provider.
2. **Account 2** contains the actual workloads and trusts Account 1.
3. The developer authenticates once with Account 1 via the CLI and assumes roles into Account 2 on demand without storing long-lived credentials.

---

## 2. Server-Side Configuration (IAM Identity Center)

### Enabling Multi-Account Permissions

Instances of IAM Identity Center provisioned by application suites (such as AWS App Studio or AWS Builder Spaces) often start in **Application-Only mode** (`PermissionSetsEnabled: false`). In this state, multi-account permissions are hidden.

To enable multi-account permissions across the organization:

1. Open the **IAM Identity Center Console** in the Management Account.
2. Navigate to **Settings** $\rightarrow$ **Management**.
3. Under **Multi-account permissions**, click **Enable**.

Alternatively, enable it via AWS CLI / CloudShell:

```bash
aws sso-admin update-instance \
  --instance-arn arn:aws:sso:::instance/ssoins-EXAMPLE12345678 \
  --permission-sets-enabled \
  --region us-east-1
```

Once enabled, the **AWS accounts** and **Permission sets** menus will appear in the navigation sidebar.

### Creating the Permission Set

1. In the left navigation, choose **Multi-account permissions** $\rightarrow$ **Permission sets**.
2. Click **Create permission set**.
3. Select **Predefined permission set** $\rightarrow$ choose **`AdministratorAccess`**.
4. Configure session settings:
   * **Session duration**: Set to **`4 hours`**, **`8 hours`**, or **`12 hours`** to avoid frequent CLI re-authentication during daily development.
   * **Relay state**: Leave empty for standard CLI workflows.
5. Click **Create**.

### Assigning Accounts to Users

1. In the left navigation, select **AWS accounts**.
2. Select your account (e.g. `Organization Management Account`).
3. Click **Assign users or groups**.
4. On the **Users** tab, select the target user identity (`devops-user@example.com`).
5. On the **Permission sets** tab, select **`AdministratorAccess`**.
6. Review and submit the assignment.

---

## 3. Client-Side Configuration (AWS CLI)

Modern AWS CLI v2 supports the OAuth2 **Device Authorization Grant flow (`--use-device-code`)**, which is ideal for remote development instances and headless terminals. Combining it with `--no-browser` prevents the CLI from attempting to launch a local browser on SSH/headless servers.

### Initializing the SSO Session

Run the configuration command in your terminal:

```bash
aws configure sso --no-browser --use-device-code
```

Provide the session parameters (your SSO start URL may use either `*.awsapps.com/start` or the newer `ssoins-*.portal.<region>.app.aws` format):

```text
SSO session name (Recommended): my-org-sso
SSO start URL [None]: https://ssoins-EXAMPLE12345678.portal.us-east-1.app.aws
SSO region [None]: us-east-1
SSO registration scopes [sso:account:access]: <Enter>
```

The CLI outputs a verification link, an 8-character code, and a convenience autofill URL:

```text
Browser will not be automatically opened.
Please visit the following URL:

https://us-east-1.signin.aws/platform/authorize?request_uri=...&identitystore_id=...

Then enter the code:

ABCD-EFGH

Alternatively, you may visit the following URL which will autofill the code upon loading:
https://us-east-1.signin.aws/platform/authorize?request_uri=...&identitystore_id=...
```

1. Open the URL on any browser (the autofill link pre-populates the code).
2. Confirm the code and click **Allow access**.
3. Return to the terminal to select the target account (if multiple accounts are assigned) and finalize the profile binding:

```text
There are 2 AWS accounts available to you.
Using the account ID 111122223333
The only role available to you is: AdministratorAccess
Using the role name "AdministratorAccess"
Default client Region [None]: ap-southeast-2
CLI default output format (json if not specified) [None]: json
Profile name [AdministratorAccess-111122223333]: my-org-sso-111122223333
```

### Inspecting Authenticated Identity & Profile Isolation

The SSO session is now established. Verify the active SSO identity and confirm it remains isolated from your `default` profile:

```bash
aws sts get-caller-identity --profile my-org-sso-111122223333
```

Output:
```json
{
    "UserId": "AROAEXAMPLEKEYID:devops-user@example.com",
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_AdministratorAccess_EXAMPLE12345678/devops-user@example.com"
}
```

Check `default` to ensure existing static or fallback credentials were not overwritten:

```bash
aws sts get-caller-identity --profile default
```

### Verifying Effective Permissions & Inspecting the Reserved SSO Role

Having an assumed SSO role does not guarantee an action will succeed if an AWS Organizations **Service Control Policy (SCP)** applies an explicit `Deny` (for instance, on restricted or un-upgraded free-tier accounts). Running a quick IAM read/write test validates real effective permissions end-to-end:

```bash
aws iam create-group --group-name sso-test-group --profile my-org-sso-111122223333
```

Output on an unrestricted account:
```json
{
    "Group": {
        "Path": "/",
        "GroupName": "sso-test-group",
        "GroupId": "AGPAEXAMPLEGROUPID123",
        "Arn": "arn:aws:iam::111122223333:group/sso-test-group",
        "CreateDate": "2026-11-27T03:07:21+00:00"
    }
}
```

Verify retrieval and clean up the test group:

```bash
aws iam get-group --group-name sso-test-group --profile my-org-sso-111122223333
aws iam delete-group --group-name sso-test-group --profile my-org-sso-111122223333
```

To audit the exact IAM role that IAM Identity Center provisioned (and obtain the exact role name/ARN needed for cross-account trust policies in Section 4), query the `/aws-reserved/sso.amazonaws.com/` path prefix:

```bash
aws iam list-roles \
  --path-prefix /aws-reserved/sso.amazonaws.com/ \
  --query 'Roles[].RoleName' \
  --profile my-org-sso-111122223333
```

Output:
```json
[
    "AWSReservedSSO_AdministratorAccess_EXAMPLE12345678"
]
```

Pass the returned role name directly (without `< >` angle brackets, which bash interprets as file redirection) to inspect both attached managed policies and inline policies:

```bash
aws iam list-attached-role-policies \
  --role-name AWSReservedSSO_AdministratorAccess_EXAMPLE12345678 \
  --profile my-org-sso-111122223333

aws iam list-role-policies \
  --role-name AWSReservedSSO_AdministratorAccess_EXAMPLE12345678 \
  --profile my-org-sso-111122223333
```

For a standard predefined `AdministratorAccess` permission set, managed policies show `AdministratorAccess` and inline policies return an empty list:

```json
{
    "AttachedPolicies": [
        {
            "PolicyName": "AdministratorAccess",
            "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
        }
    ]
}
```
```json
{
    "PolicyNames": []
}
```

---

## 4. Jumping to Workload Accounts (Account 2)

An Identity Hub account authenticates who you are, but day-to-day operations take place in workload accounts. The AWS CLI supports **Profile Chaining** to jump automatically from the SSO identity into the target account.

### Workload Account IAM Role (Terraform)

In Account 2 (`222233334444`), deploy a cross-account IAM role that trusts the Identity Hub:

```hcl
module "cross_account_admin_role" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-assumable-role"
  version = "~> 5.0"

  create_role = true
  role_name   = "DevOpsCrossAccountAdminRole"

  max_session_duration = 14400 # 4 hours

  # Trust Policy: Grants access to the Hub account root and the SSO execution role
  trusted_role_arns = [
    "arn:aws:iam::111122223333:root",
    "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_EXAMPLE12345678"
  ]

  # Permissions granted within the workload account
  custom_role_policy_arns = [
    "arn:aws:iam::aws:policy/AdministratorAccess"
  ]
}
```

### Configuring CLI Profile Chaining

In `~/.aws/config`, define a chained profile:

```ini
[profile workload-via-sso]
source_profile = my-org-sso-111122223333
role_arn = arn:aws:iam::222233334444:role/DevOpsCrossAccountAdminRole
region = ap-southeast-2
output = json
```

### Underlying Execution Mechanism

When running a command targeting the workload account:

```bash
aws s3 ls --profile workload-via-sso
```

The underlying AWS CLI (botocore) executes the following sequence:

1. **Token Retrieval**: Reads the cached OAuth2 token from `~/.aws/sso/cache/`.
2. **Federation Call**: Calls `sso:GetRoleCredentials` against Account 1 (`111122223333`) to obtain short-lived SigV4 credentials.
3. **AssumeRole Jump**: Calls `sts:AssumeRole` against Account 2 (`222233334444`) specifying `role_arn = arn:aws:iam::222233334444:role/DevOpsCrossAccountAdminRole`.
4. **Target Execution**: Signs and executes the requested S3/EC2/EKS operation with Account 2's temporary STS credentials.

Caller identity when running under this profile reflects the target workload account:

```json
{
    "Account": "222233334444",
    "Arn": "arn:aws:sts::222233334444:assumed-role/DevOpsCrossAccountAdminRole/botocore-session-..."
}
```

---

## 5. Daily Operations & Token Refresh

When the SSO session expires (after the configured session duration), re-authenticate with a single command:

```bash
aws sso login --profile my-org-sso-111122223333
```

On headless/SSH machines, add `--no-browser --use-device-code` if needed. Approve the prompt in your browser, and all chained profiles pointing to workload accounts resume normal operation immediately.

### Checking Cached Credential Expiration

AWS CLI v2 maintains two separate local caches:
* `~/.aws/sso/cache/`: Stores the OIDC SSO portal access/refresh tokens.
* `~/.aws/cli/cache/`: Stores the short-lived STS role credentials obtained from `sso:GetRoleCredentials`.

To inspect when your currently cached STS credentials expire and compare against the current UTC time:

```bash
grep -o '"Expiration": "[^"]*"' ~/.aws/cli/cache/*.json
date -u
```

Example output:
```text
"Expiration": "2026-11-27T06:39:11Z"
Fri Nov 27 05:42:00 UTC 2026
```

As long as the cached credential `Expiration` is in the future (or the SSO OIDC token in `~/.aws/sso/cache/` is still valid to refresh STS credentials silently), commands continue to succeed without re-running `aws sso login`.

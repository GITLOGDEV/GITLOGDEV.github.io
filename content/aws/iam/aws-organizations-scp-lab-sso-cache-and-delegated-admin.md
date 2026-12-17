---
title: "AWS Organizations SCP Lab: Blocking Session-ARN Bypasses, Delegated Admin UI Quirks, and SSO CLI Cache Troubleshooting"
date: 2026-12-04T08:40:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "Organizations", "SCP", "Permissions Boundary", "SSO", "Identity Center", "Cloud Security"]
aliases: ["/posts/aws-organizations-scp-lab-sso-cache-and-delegated-admin/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Hands-on AWS Organizations SCP lab proving how a Service Control Policy blocks the same-account Session-ARN Permissions Boundary bypass and member-account AdministratorAccess, troubleshooting stale ~/.aws/cli/cache InvalidClientTokenId errors and Delegated Admin IAM sidebar visibility, plus an architectural deep dive into SCP vs. Permissions Boundary and 7 production guardrails."
---

## Official Documentation References
* [AWS Organizations User Guide: Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
* [AWS Organizations User Guide: Delegated administrator for AWS Organizations](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_delegate_policies.html)
* [AWS IAM Policy Reference: Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
* Companion Guides:
  * [AWS IAM Permissions Boundaries, Session Policies, and Policy Evaluation Order: Hands-On Lab](/aws/iam/aws-iam-permissions-boundaries-and-evaluation-order/)
  * [AWS IAM Identity Center (SSO) & Cross-Account Access](/aws/iam/aws-iam-identity-center-sso-and-cross-account-guide/)
  * [AWS IAM Policy Architecture: Identity vs. Resource Policies](/aws/iam/aws-policy/)

---

## 1. Multi-Account Topology & Delegated Admin UI Reality Check

In our [previous Permissions Boundaries lab](/aws/iam/aws-iam-permissions-boundaries-and-evaluation-order/#nuance-2-same-account-resource-policy-exception), we proved a subtle IAM edge case: a **same-account S3 bucket policy** naming an **exact live STS Session ARN** (`arn:aws:sts::111122223333:assumed-role/...`) bypasses implicit denies in both a **Permissions Boundary** and an STS **`--policy` Session Policy**.

To verify how an **AWS Organizations Service Control Policy (SCP)** closes that gap, you need access to the **Organization Management Account**, not just a workload or Identity Delegated Admin account:

```text
                AWS Organization (o-exampleorg01 / Root: r-exmp)
                                      │
       ┌──────────────────────────────┼──────────────────────────────┐
       ▼                              ▼                              ▼
Management Account            Identity Delegated Admin      Member Workload Account
  (999988887777)                   (222233334444)                 (111122223333)
• Immune to SCPs & RCPs       • Delegated for:              • Target of SCP test
• Owns SCP/RCP lifecycle        - sso.amazonaws.com         • Runs scp-lab-role +
  (unless explicitly            - account-access.amazonaws.com  AdministratorAccess
   delegated via resource     • Still a MEMBER account      • Even SSO Admin is
   policy)                      (SCPs still apply here!)      blocked by SCP Deny
```

### Why a Delegated Admin Account Sees "Service control policies" in the IAM Console
When you sign in to an **Identity Delegated Admin** member account (`222233334444`) and open the **IAM Console**, the left sidebar under **Multi-account access** displays:
- `Account access manager`
- `Organization activity`
- `Service control policies`
- `Resource control policies`
- `Root access management`

**Menu visibility does not mean delegation.** Inspecting the organization from the Management Account (`999988887777`) explains why:

```bash
aws organizations list-delegated-services-for-account \
  --account-id 222233334444 \
  --profile adminaccess-999988887777 \
  --region us-east-1
```

```json
{
    "DelegatedServices": [
        {
            "ServicePrincipal": "account-access.amazonaws.com"
        },
        {
            "ServicePrincipal": "sso.amazonaws.com"
        }
    ]
}
```

And checking for an AWS Organizations resource-based delegation policy:

```bash
aws organizations describe-resource-policy \
  --profile adminaccess-999988887777 \
  --region us-east-1
```

```text
aws: [ERROR]: An error occurred (ResourcePolicyNotFoundException) when calling the DescribeResourcePolicy operation: No resource-based policy found.
```

Because `account-access.amazonaws.com` is registered, IAM renders the *Multi-account access* menu group, **but without an explicit AWS Organizations resource-based delegation policy (`organizations:PutResourcePolicy`), the delegated account cannot create, edit, or attach SCPs/RCPs.** Those actions remain restricted to the Management Account (`999988887777`).

---

## 2. IAM Identity Center CLI Setup & Stale Cache Gotcha (`InvalidClientTokenId`)

### Reusing an Existing `sso-session` Without Re-Running `aws configure sso`
Once you assign your IAM Identity Center permission set (`adminaccess`) to the Management Account (`999988887777`) in the Identity Center portal, you do **not** need to re-run the interactive `aws configure sso` wizard if `~/.aws/config` already defines your `[sso-session]`. Just append a 4-line profile referencing the same `sso_session`:

```ini
[profile adminaccess-111122223333]
sso_session = org-sso-session
sso_account_id = 111122223333
sso_role_name = adminaccess

[profile adminaccess-999988887777]
sso_session = org-sso-session
sso_account_id = 999988887777
sso_role_name = adminaccess

[sso-session org-sso-session]
sso_start_url = https://ssoins-EXAMPLE12345678.portal.us-east-1.app.aws
sso_region = us-east-1
sso_registration_scopes = sso:account:access
```

### Real-World Gotcha: `InvalidClientTokenId` After Removing and Re-Assigning a User
If you test the new CLI profile once (`aws sts get-caller-identity` succeeds), and then **remove and re-assign** the user or permission set on that AWS account in IAM Identity Center, subsequent CLI calls on that profile can suddenly fail while other account profiles in the same SSO session keep working:

```bash
$ aws sts get-caller-identity --profile adminaccess-999988887777
aws: [ERROR]: An error occurred (InvalidClientTokenId) when calling the GetCallerIdentity operation: The security token included in the request is invalid.

$ aws sts get-caller-identity --profile adminaccess-111122223333
{
    "UserId": "AROAXAMPLEMEMBERID:devops-user@example.com",
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_adminaccess_EXAMPLEMEMB01/devops-user@example.com"
}
```

#### Root Cause (Verified with `--debug`)
Running `--debug` immediately reveals why the CLI keeps failing:

```text
botocore.credentials - DEBUG - Credentials for role retrieved from cache.
<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
</ErrorResponse>
```

1. Your first `get-caller-identity` cached the temporary STS role credentials in `~/.aws/cli/cache/<sha1>.json` (with an expiration ~1 hour in the future).
2. Removing and re-assigning the permission set in Identity Center deletes/re-provisions the underlying `AWSReservedSSO_adminaccess_<hash>` IAM role in the target account (changing both the role's unique `AROA...` ID and hash suffix), which invalidates the old STS session token server-side.
3. Because the cached file in `~/.aws/cli/cache/` has not yet reached its local `Expiration` timestamp, AWS CLI keeps sending the **revoked cached token** instead of requesting new role credentials from SSO.

#### Fix
Clear the local STS role credential cache (and run `aws sso login` only if you recreated the SSO user itself):

```bash
rm -f ~/.aws/cli/cache/*.json
aws sts get-caller-identity --profile adminaccess-999988887777
```

Notice how both the `UserId` (`AROA...`) and `AWSReservedSSO_adminaccess_<suffix>` change after re-provisioning:

```text
Before removal: AROAXAMPLEOLDROLEID:devops-user@example.com  -> AWSReservedSSO_adminaccess_oldhash01
After reassign: AROAXAMPLENEWROLEID:devops-user@example.com  -> AWSReservedSSO_adminaccess_newhash02
```

---

## 3. Hands-On SCP Lab: Overriding the Same-Account Session-ARN Bypass

This lab proves that while a **same-account S3 bucket policy** naming an exact STS Session ARN can bypass an implicit deny in a **Permissions Boundary**, an **Organization SCP** still enforces a hard guardrail across the member account — stopping both the bypassed session and the member account's own `AdministratorAccess` SSO role.

### Step 1: Verify Policy Types on the Org Root (`999988887777`)
Confirm `SERVICE_CONTROL_POLICY` is enabled before creating policies:

```bash
export MGMT_PROFILE=adminaccess-999988887777
export MEMBER_PROFILE=adminaccess-111122223333
export ACC_ID=111122223333
export AWS_REGION=ap-southeast-2

aws organizations describe-organization --profile "$MGMT_PROFILE" --region us-east-1
aws organizations list-roots --profile "$MGMT_PROFILE" --region us-east-1
```

In `list-roots`, verify `PolicyTypes` includes `SERVICE_CONTROL_POLICY` with `"Status": "ENABLED"` (if not, enable it via `aws organizations enable-policy-type --root-id <root-id> --policy-type SERVICE_CONTROL_POLICY`).

### Step 2: Baseline Without SCP (Session-ARN Bypass Succeeds)
Create a temporary test bucket, an `S3ReadOnlyBoundary` policy (which omits `s3:PutObject`), and `scp-lab-role` (`AdministratorAccess` + `ScpLabReadOnlyBoundary`) in member account `111122223333`, then grant `s3:PutObject` in the bucket policy to the exact assumed-role Session ARN:

```bash
export SCP_BUCKET="scp-test-${ACC_ID}-$(date +%s)"
echo "scp lab" > /tmp/scp-hello.txt
aws s3 mb "s3://${SCP_BUCKET}" --region "$AWS_REGION" --profile "$MEMBER_PROFILE"

cat <<EOF > /tmp/scp-trust.json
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

cat <<EOF > /tmp/scp-ro-boundary.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": "*"
    }
  ]
}
EOF

BOUNDARY_ARN=$(aws iam create-policy \
  --policy-name ScpLabReadOnlyBoundary \
  --policy-document file:///tmp/scp-ro-boundary.json \
  --profile "$MEMBER_PROFILE" \
  --query 'Policy.Arn' --output text)

aws iam create-role \
  --role-name scp-lab-role \
  --assume-role-policy-document file:///tmp/scp-trust.json \
  --permissions-boundary "$BOUNDARY_ARN" \
  --profile "$MEMBER_PROFILE"

aws iam attach-role-policy \
  --role-name scp-lab-role \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "$MEMBER_PROFILE"

cat <<EOF > /tmp/bp-scp-session.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:sts::${ACC_ID}:assumed-role/scp-lab-role/scp-session" },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::${SCP_BUCKET}/*"
    }
  ]
}
EOF

aws s3api put-bucket-policy \
  --bucket "$SCP_BUCKET" \
  --policy file:///tmp/bp-scp-session.json \
  --profile "$MEMBER_PROFILE"

sleep 10

(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/scp-lab-role" \
    --role-session-name scp-session \
    --profile "$MEMBER_PROFILE" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')

  echo "=== Baseline (no SCP): Exact Session ARN bypasses Boundary (must SUCCEED) ==="
  aws s3 cp /tmp/scp-hello.txt "s3://${SCP_BUCKET}/before-scp.txt"
)
```

**Observed Output:**
```text
=== Baseline (no SCP): Exact Session ARN bypasses Boundary (must SUCCEED) ===
upload: /tmp/scp-hello.txt to s3://scp-test-111122223333-1796373222/before-scp.txt
```

Even though `ScpLabReadOnlyBoundary` does not allow `s3:PutObject`, the same-account bucket policy naming the exact `scp-lab-role/scp-session` ARN lets the upload succeed.

### Step 3: Attach Scoped SCP from Management Account (`999988887777`) & Re-Test
Now create an SCP scoped strictly to `arn:aws:s3:::scp-test-*/*` (so nothing else in the account is impacted) and attach it directly to member account `111122223333`:

```bash
cat <<'EOF' > /tmp/scp-deny-test.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyPutToScpTestBuckets",
      "Effect": "Deny",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::scp-test-*/*"
    }
  ]
}
EOF

SCP_ID=$(aws organizations create-policy \
  --name DenyScpTestBucketPut \
  --description "Lab test: SCP overrides same-account resource policy exception" \
  --type SERVICE_CONTROL_POLICY \
  --content file:///tmp/scp-deny-test.json \
  --profile "$MGMT_PROFILE" --region us-east-1 \
  --query 'Policy.PolicySummary.Id' --output text)

echo "Created SCP: $SCP_ID"

aws organizations attach-policy \
  --policy-id "$SCP_ID" \
  --target-id "$ACC_ID" \
  --profile "$MGMT_PROFILE" --region us-east-1

sleep 5

(
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::${ACC_ID}:role/scp-lab-role" \
    --role-session-name scp-session \
    --profile "$MEMBER_PROFILE" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | awk '{print $1}')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | awk '{print $2}')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | awk '{print $3}')

  echo "=== With SCP: Same Session ARN must FAIL (explicit deny in an SCP) ==="
  aws s3 cp /tmp/scp-hello.txt "s3://${SCP_BUCKET}/after-scp.txt" || true
)

echo "=== With SCP: Even member account adminaccess must FAIL on scp-test-* ==="
aws s3 cp /tmp/scp-hello.txt "s3://${SCP_BUCKET}/admin-after-scp.txt" --profile "$MEMBER_PROFILE" || true
```

**Observed Output:**
```text
Created SCP: p-example1
=== With SCP: Same Session ARN must FAIL (explicit deny in an SCP) ===
upload failed: /tmp/scp-hello.txt to s3://scp-test-111122223333-1796373222/after-scp.txt An error occurred (AccessDenied) when calling the PutObject operation: User: arn:aws:sts::111122223333:assumed-role/scp-lab-role/scp-session is not authorized to perform: s3:PutObject on resource: "arn:aws:s3:::scp-test-111122223333-1796373222/after-scp.txt" with an explicit deny in a service control policy: arn:aws:organizations::999988887777:policy/o-exampleorg01/service_control_policy/p-example1
=== With SCP: Even member account adminaccess must FAIL on scp-test-* ===
upload failed: /tmp/scp-hello.txt to s3://scp-test-111122223333-1796373222/admin-after-scp.txt An error occurred (AccessDenied) when calling the PutObject operation: User: arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_adminaccess_EXAMPLEMEMB01/devops-user@example.com is not authorized to perform: s3:PutObject on resource: "arn:aws:s3:::scp-test-111122223333-1796373222/admin-after-scp.txt" with an explicit deny in a service control policy: arn:aws:organizations::999988887777:policy/o-exampleorg01/service_control_policy/p-example1
```

### Key Takeaways from the Error Messages
1. **SCPs cannot be bypassed by same-account resource policies:** The exact Session ARN (`scp-lab-role/scp-session`) that bypassed `ScpLabReadOnlyBoundary` via the S3 bucket policy was immediately blocked once the SCP was attached (`with an explicit deny in a service control policy`).
2. **SCPs override `AdministratorAccess` in member accounts:** Even the member account's SSO `AdministratorAccess` role (`AWSReservedSSO_adminaccess_*`) hit the exact same explicit SCP deny.
3. **Clear root-cause attribution:** AWS explicitly names the blocking SCP ARN (`arn:aws:organizations::999988887777:policy/o-exampleorg01/service_control_policy/p-example1`) in `AccessDenied`, making SCP troubleshooting unambiguous.

---

## 4. Deep Dive: Why Do We Need SCPs When We Already Have Permissions Boundaries?

A common question after learning both mechanisms is: *"In practice, doesn't a Permissions Boundary limit normal users/roles while an SCP limits `AdministratorAccess` users?"*

That intuition captures how teams feel them day-to-day, **but the real architectural boundary isn't "normal user vs. admin" — it is "inside the account vs. outside the account."**

### Refining the Mental Model: Inside vs. Outside the Account

1. **A Permissions Boundary CAN limit an admin role too:** Look back at Step 2 of our lab — `scp-lab-role` had `AdministratorAccess` attached, yet `ScpLabReadOnlyBoundary` successfully restricted it to S3 read-only. A boundary caps *any* IAM user or role it is attached to, regardless of how broad its identity policy is.
2. **An SCP limits EVERYONE in the member account, not just admins:** An SCP applies simultaneously to normal users, developer roles, `AdministratorAccess` SSO sessions, and even the member account's **root user**. You simply *notice* an SCP most when testing as an admin because normal users usually lack the blocked permission in their identity policies anyway.
3. **Why Boundaries Alone Cannot Replace SCPs:** A Permissions Boundary is configured *inside* the account to let admins safely delegate role creation (e.g., letting developers create Lambda/ECS roles without privilege escalation). Because it lives inside the account's IAM plane, **a Permissions Boundary cannot protect the organization from the person who holds IAM admin privileges in that account** (or an attacker who compromises an admin session). An SCP is enforced from *outside* the account by the Organization Management Account (`999988887777`).

### Five Gaps That Permissions Boundaries Leave Open

| Dimension | IAM Permissions Boundary | AWS Organizations SCP |
| :--- | :--- | :--- |
| **1. Who sets & can remove it?** | Set **inside** the account. Anyone in that account with `AdministratorAccess` (or `iam:DeleteRolePermissionsBoundary`) can detach it or edit the boundary policy. | Set **outside** the account (Org Management Account). Neither member-account `AdministratorAccess` nor the member root user can detach or edit it. |
| **2. Coverage** | **Opt-in per identity** (attached one user or role at a time). Any role created without a boundary has no boundary ceiling. | **Automatic across the account/OU**, covering every existing principal and any new accounts moved into the OU. |
| **3. Root user** | **Cannot** be attached to an account's root user. | **Applies** to member-account root users. |
| **4. Same-account resource policy** | **Bypassable via exact Session ARN:** As proven in Step 2, a same-account S3 bucket policy naming the live STS Session ARN bypasses an implicit deny in the boundary. | **Not bypassable:** As proven in Step 3, an explicit `Deny` in an SCP blocks the request even when the bucket policy names the exact Session ARN. |
| **5. Governance scope** | Limits a **single IAM user or role** (safe delegation ceiling). | Enforces **company-wide invariants** across entire accounts and Organizational Units (OUs). |

In AWS policy evaluation, effective permissions for an in-account principal are bounded by the intersection of every active layer (where **any explicit `Deny` at any layer immediately wins**):

```text
Effective Access = Identity Policy ∩ Permissions Boundary ∩ SCP ∩ Session Policy
                   (and an explicit Deny in ANY policy overrides all Allows)
```

---

### 7 Production Guardrail Patterns (Including How SCPs Enforce Boundaries)

#### 1. The Glue Pattern: Using an SCP to Force Permissions Boundaries on Developer-Created Roles
In workload accounts, platform teams often grant developers `iam:CreateRole` so they can deploy serverless or container workloads independently. Without an SCP, a developer with IAM write rights could omit the boundary, detach it, or overwrite the boundary policy. An SCP makes the Permissions Boundary tamper-proof:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "MustAttachBoundaryOnCreateOrChange",
      "Effect": "Deny",
      "Action": [
        "iam:CreateRole",
        "iam:PutRolePermissionsBoundary"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "iam:PermissionsBoundary": "arn:aws:iam::*:policy/DevBoundary"
        }
      }
    },
    {
      "Sid": "CannotRemoveBoundary",
      "Effect": "Deny",
      "Action": "iam:DeleteRolePermissionsBoundary",
      "Resource": "*"
    },
    {
      "Sid": "CannotModifyOrDeleteBoundaryPolicy",
      "Effect": "Deny",
      "Action": [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion"
      ],
      "Resource": "arn:aws:iam::*:policy/DevBoundary"
    }
  ]
}
```

#### 2. Data Residency & Region Lock (GDPR / Financial Regulation)
Enforcing "EU accounts may only run regional workloads in `eu-central-1` and `eu-west-1`" via boundaries would require attaching a boundary to every single role and hoping no admin removes it. One SCP on the EU OU enforces it globally while using `NotAction` so global control-plane services (IAM, STS, Route 53, CloudFront, Support) keep working:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyNonApprovedRegions",
      "Effect": "Deny",
      "NotAction": [
        "iam:*",
        "sts:*",
        "organizations:*",
        "support:*",
        "cloudfront:*",
        "route53:*"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:RequestedRegion": [
            "eu-central-1",
            "eu-west-1"
          ]
        }
      }
    }
  ]
}
```

#### 3. Protecting Audit & Security Tooling from Compromised Admin Keys
When attackers compromise an `AdministratorAccess` session, one of their first moves is disabling logging and threat detection. This SCP blocks tampering with CloudTrail, GuardDuty, and AWS Config for everyone except a dedicated `SecurityBreakGlass` role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectAuditAndThreatDetection",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "guardduty:DeleteDetector",
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotLike": {
          "aws:PrincipalArn": "arn:aws:iam::*:role/SecurityBreakGlass"
        }
      }
    }
  ]
}
```

#### 4. Preventing Member Accounts from Escaping Governance
Deny `organizations:LeaveOrganization` across all member accounts. Without this statement, a standalone-billed member account admin could leave the AWS Organization and instantly shed every attached SCP.

#### 5. Locking Down Member Account Root Users
Deny actions when `aws:PrincipalArn` matches `arn:aws:iam::*:root`. Permissions Boundaries cannot be attached to root users at all; only an SCP (or Organizations Root Access Management) can neutralize member root credentials.

#### 6. Sandbox Cost Guardrails
In developer sandbox OUs, deny `ec2:RunInstances` when `ec2:InstanceType` is outside `["t3.*", "t4g.*"]`, and deny purchasing Reserved Instances or Savings Plans so a single mistake cannot trigger five-figure hourly spend.

#### 7. Hard Account-Level Encryption & Public-Access Guardrails
Deny `s3:PutAccountPublicAccessBlock` and `ec2:DisableEbsEncryptionByDefault` so no principal — regardless of `AdministratorAccess` — can disable S3 Block Public Access or turn off default EBS encryption.

---

### Where SCPs Stop (and Why Resource Control Policies Come Next)

- **SCPs never grant permissions** — they only set a maximum ceiling on principals inside member accounts.
- **Exemptions:** SCPs do **not** apply to the **Organization Management Account** (`999988887777`) or to **service-linked roles**.
- **Principal-centric blind spot:** An SCP restricts what *your organization's principals* can do, **but it never evaluates against external principals in outside AWS accounts** accessing a misconfigured S3 bucket, KMS key, or IAM role trust policy in your account. Closing that resource-side perimeter is the job of **Resource Control Policies (RCPs)**.

**One-Line Summary of All Three Guardrails:**
- **Permissions Boundary:** Maximum permissions a specific IAM user or role can have — *set inside the account for safe delegation*.
- **Service Control Policy (SCP):** Actions principals in a member account can never take — *set by the Org so even account admins cannot bypass it*.
- **Resource Control Policy (RCP):** Who can never access member-account resources — *set by the Org to block external principals outside your data perimeter*.

---

## 5. Cleanup

Detach and delete the SCP first, then remove the test S3 bucket, IAM role, boundary policy, and `/tmp` JSON files:

```bash
aws organizations detach-policy \
  --policy-id "$SCP_ID" \
  --target-id "$ACC_ID" \
  --profile "$MGMT_PROFILE" --region us-east-1

aws organizations delete-policy \
  --policy-id "$SCP_ID" \
  --profile "$MGMT_PROFILE" --region us-east-1

aws s3 rb "s3://${SCP_BUCKET}" --force --profile "$MEMBER_PROFILE"
aws iam detach-role-policy \
  --role-name scp-lab-role \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
  --profile "$MEMBER_PROFILE"
aws iam delete-role-permissions-boundary \
  --role-name scp-lab-role \
  --profile "$MEMBER_PROFILE"
aws iam delete-role \
  --role-name scp-lab-role \
  --profile "$MEMBER_PROFILE"
aws iam delete-policy \
  --policy-arn "$BOUNDARY_ARN" \
  --profile "$MEMBER_PROFILE"

rm -f /tmp/scp-hello.txt /tmp/scp-trust.json /tmp/scp-ro-boundary.json /tmp/bp-scp-session.json /tmp/scp-deny-test.json
```

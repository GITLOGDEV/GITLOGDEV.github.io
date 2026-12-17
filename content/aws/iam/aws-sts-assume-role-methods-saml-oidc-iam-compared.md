---
title: "AWS STS Role Assumption Compared: AssumeRole vs. AssumeRoleWithSAML vs. AssumeRoleWithWebIdentity"
date: 2026-12-04T03:15:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "STS", "SSO", "SAML", "OIDC", "Pod Identity", "IRSA"]
aliases: ["/posts/aws-sts-assume-role-methods-saml-oidc-iam-compared/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Side-by-side comparison of the three AWS STS role-assumption APIs (sts:AssumeRole, sts:AssumeRoleWithSAML, and sts:AssumeRoleWithWebIdentity) plus sts:TagSession — covering real Trust Policies from IAM Identity Center (SSO), EKS Pod Identity, IRSA, GitHub Actions OIDC, and CLI role switching."
---

## Official Documentation References
* [AWS STS API Reference: AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)
* [AWS STS API Reference: AssumeRoleWithSAML](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html)
* [AWS STS API Reference: AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
* [AWS IAM User Guide: Passing session tags in AWS STS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html)
* Companion Guides:
  * [AWS IAM Policy Architecture: Identity vs. Resource Policies](/aws/iam/aws-policy/)
  * [AWS IAM Identity Center (SSO) & Cross-Account Access](/aws/iam/aws-iam-identity-center-sso-and-cross-account-guide/)
  * [Amazon EKS Pod Identity vs. IRSA](/aws/eks/aws-eks-pod-identity-vs-irsa-terraform-guide/)

---

## 1. The Core Mental Model: Every Role Needs a Trust Policy

An **IAM User** (username/password or static `AKIA...` access keys) has no Trust Policy because it is a permanent identity itself.

By contrast, **every IAM Role** — whether used by a human via SSO, a developer switching roles in CLI, an EC2 instance, a Kubernetes Pod, or a GitHub Actions workflow — **must** have a Trust Policy (`AssumeRolePolicyDocument`). What changes is **which Principal is trusted** and **which STS API knocks on the door**:

```text
                       AWS STS ROLE ASSUMPTION
                                 │
      ┌──────────────────────────┼──────────────────────────┐
      ▼                          ▼                          ▼
sts:AssumeRole        sts:AssumeRoleWithSAML     sts:AssumeRoleWithWebIdentity
(AWS IAM / Service)     (SAML 2.0 / AWS SSO)       (OIDC JWT Federation)
      │                          │                          │
 • IAM User -> Role        • IAM Identity Center     • EKS IRSA Pods
 • Cross-Account Role      • Okta / Entra SAML       • GitHub Actions OIDC
 • EC2 / Lambda            • ADFS Enterprise SSO     • Google / Cognito OIDC
 • EKS Pod Identity          (+ sts:TagSession)
   (+ sts:TagSession)
```

### Side-by-Side Comparison

| Dimension | `sts:AssumeRole` | `sts:AssumeRoleWithSAML` | `sts:AssumeRoleWithWebIdentity` |
| :--- | :--- | :--- | :--- |
| **Trust Policy `"Principal"`** | `"AWS": "..."` or `"Service": "..."` | `"Federated": "arn:aws:iam::...:saml-provider/..."` | `"Federated": "arn:aws:iam::...:oidc-provider/..."` |
| **Credential / Proof Required** | Valid AWS SigV4 identity (or AWS Service control plane) | Signed **SAML 2.0 XML assertion** from IdP | Signed **OIDC JWT token** from OIDC provider |
| **Caller Needs `sts:AssumeRole` Policy?** | **Yes** (for `"AWS"` principals) | **No** (federated SAML proof + Trust Policy controls access) | **No** (OIDC JWT + Trust Policy controls access) |
| **Commonly Paired With `sts:TagSession`?** | Yes for **EKS Pod Identity** (`pods.eks.amazonaws.com`) & tagged role chaining | **Yes** (standard on `AWSReservedSSO_*` roles) | Optional (supports session tags if configured) |
| **Real-World Examples** | CLI role switching, cross-account roles, EC2/Lambda, **EKS Pod Identity** | **AWS IAM Identity Center (SSO)** Console SAML, Okta/Ping/ADFS | **EKS IRSA**, **GitHub Actions OIDC**, Cognito/Google/Apple login |

---

## 2. `sts:AssumeRole` — IAM Principals, Cross-Account, and AWS Services

`sts:AssumeRole` is used when the caller is **already inside AWS** (either an IAM User/Role or an AWS Service).

### Case A: IAM User or Role → Target Role
When an IAM user or SSO session switches into another IAM role in the CLI:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

> **Important misconception:** `"Principal": {"AWS": "arn:aws:iam::111122223333:root"}` does **not** let every user in account `111122223333` assume the role. It only delegates trust to the account; the calling user/role **must also** have an identity policy allowing `sts:AssumeRole` on that target role ARN (or be an Admin). See [AssumeRole Root vs. User Deep Dive](/aws/iam/aws-iam-assume-role-root-vs-user-deep-dive/).

### Case B: AWS Service → Target Role (Including EKS Pod Identity)
AWS services like EC2, Lambda, and **EKS Pod Identity** also use `sts:AssumeRole` — just with `"Service"` instead of `"AWS"`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "pods.eks.amazonaws.com" },
      "Action": [
        "sts:AssumeRole",
        "sts:TagSession"
      ]
    }
  ]
}
```

Notice why **EKS Pod Identity** includes `sts:TagSession`: AWS automatically attaches session tags (such as `eks-cluster-arn`, `kubernetes-namespace`, and `kubernetes-service-account`) to the temporary credentials so IAM policies can enforce conditions like `aws:PrincipalTag/kubernetes-namespace`.

---

## 3. `sts:AssumeRoleWithSAML` + `sts:TagSession` — AWS IAM Identity Center (SSO)

When you configure AWS IAM Identity Center (SSO) and assign a Permission Set (for example `adminaccess`), AWS **automatically creates** a reserved role in the target account (`AWSReservedSSO_adminaccess_...`) with a SAML Trust Policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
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

### Key Takeaways for SSO
1. **No `"AWS": "...:root"` needed:** Human SSO users don't use IAM User keys or `/tmp/trust-self.json`. The role trusts the auto-managed `saml-provider/AWSSSO_...` entity.
2. **Why `sts:TagSession` is included:** It allows IAM Identity Center (or SAML IdPs like Okta) to pass user/session attributes into AWS STS for Attribute-Based Access Control (ABAC) and CloudTrail auditing (`assumed-role/AWSReservedSSO_.../user@example.com`).
3. **CLI `aws sso login` vs. Console:** In the AWS CLI, `aws sso login` authenticates via the AWS Access Portal and retrieves temporary STS credentials for that `AWSReservedSSO_*` role without requiring long-lived `AKIA...` access keys.

---

## 4. `sts:AssumeRoleWithWebIdentity` — OIDC (EKS IRSA & GitHub Actions)

When workloads live **outside AWS IAM** (such as a Kubernetes Pod using IRSA or a GitHub Actions runner) and authenticate with a signed **OIDC JWT token**, they call `sts:AssumeRoleWithWebIdentity`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
        },
        "StringLike": {
          "token.actions.githubusercontent.com:sub": "repo:your-org/your-repo:*"
        }
      }
    }
  ]
}
```

### Why `AssumeRoleWithWebIdentity` Matters
* **Zero stored secrets:** No IAM User keys (`AKIA...`) or SAML XML setup — AWS verifies the JWT signature directly against the OIDC provider's JWKS endpoint.
* **Strict `"Condition"` is mandatory:** Because `"Federated"` trusts the entire OIDC provider (such as all of `token.actions.githubusercontent.com` or an entire EKS cluster OIDC issuer), **never** omit the `:sub` condition — otherwise any GitHub repo or any pod in the cluster could assume the role.

---

## 5. What Happens After Assuming a Role? (Identity Replacement, Not Merging)

A common mistake when testing `aws sts assume-role` in a terminal is thinking your original Admin permissions stay active alongside the new role:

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

  aws sts get-caller-identity
)
```

* **Inside `( ... )`:** Your caller identity is **completely replaced** by `pb-delegated-creator`. Even if your outer SSO profile had `AdministratorAccess`, AWS does **not** merge those permissions with the assumed role.
* **After `)` exits:** The temporary environment variables disappear and your outer shell automatically returns to your original SSO profile.

---

## 6. Quick Cheat Sheet: Which STS API Do You Need?

| Scenario | STS Action in Trust Policy | `"Principal"` Type |
| :--- | :--- | :--- |
| Developer/CI assumes a role in same or another AWS account | `sts:AssumeRole` | `"AWS"` |
| EC2 / Lambda / ECS task assumes an execution role | `sts:AssumeRole` | `"Service"` |
| **EKS Pod Identity** pod assumes a role | `sts:AssumeRole` + `sts:TagSession` | `"Service": "pods.eks.amazonaws.com"` |
| **AWS IAM Identity Center (SSO)** / Okta SAML user logs in | `sts:AssumeRoleWithSAML` + `sts:TagSession` | `"Federated": "...:saml-provider/..."` |
| **EKS IRSA** pod or **GitHub Actions** job gets AWS creds | `sts:AssumeRoleWithWebIdentity` | `"Federated": "...:oidc-provider/..."` |

---
title: "AWS IAM EP01 | Under the Hood: Roles, Trust Policies & STS"
date: 2026-12-16T07:55:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "STS", "SigV4", "SSO", "IMDSv2", "Architecture"]
aliases: ["/posts/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A pragmatic engineering breakdown of how AWS IAM works under the hood: SigV4-signed HTTPS requests (the JDBC analogy), how human authentication evolved over the past ten years from legacy setups to IAM Identity Center, two-way Trust Policy evaluation, and how EC2, EKS, and Lambda use STS temporary keys to authenticate and sign API requests."
---

## Official Documentation & Companion Guides
* [AWS General Reference: Signing AWS API requests (SigV4)](https://docs.aws.amazon.com/IAM/latest/UserGuide/signing-elements.html)
* [AWS IAM User Guide: Temporary security credentials in IAM (STS)](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html)
* [Amazon EC2 User Guide: Retrieve instance metadata (IMDSv2)](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)
* Deep Dive Companion: [AWS IAM AssumeRole Deep Dive: :root vs. :user/name](/aws/iam/aws-iam-assume-role-root-vs-user-deep-dive/)

---

## 1. The Underlying Protocol & Abstraction Layer

Whether you click through the AWS Console, run `aws s3 ls` in the CLI, call a client method in the AWS SDK, or run `terraform apply`, every single tool does the exact same thing on the wire:

> **It sends a stateless HTTPS request to an AWS API endpoint with an AWS Signature Version 4 (SigV4) cryptographic signature in the `Authorization` header.**

```text
  [AWS Console]     [AWS CLI]     [AWS SDK (Java/Go/Python)]     [Terraform Provider]
        │               │                     │                           │
        └───────────────┴─────────────────────┴───────────────────────────┘
                                      │
                                      ▼
         Abstraction Layer: Request Serialization + SigV4 (HMAC-SHA256) Signing
                                      │
                                      ▼
               HTTPS POST / GET (Authorization: AWS4-HMAC-SHA256 ...)
                                      │
                                      ▼
                     AWS Control Plane / Data Plane API
```

### Engineering Analogy: AWS SDK ≈ JDBC + Database Driver in Java

Many backend engineers treat the AWS Console, CLI, SDK, and Terraform as separate worlds. Comparing the AWS SDK to Java's database stack makes the architecture obvious:

| Layer | Java Database Access | AWS Application / IaC Access |
| :--- | :--- | :--- |
| **Application Layer** | Calls `PreparedStatement.executeQuery()` | Calls `s3Client.getObject()` or declares a Terraform resource |
| **Abstraction / Driver Layer** | **JDBC API + MySQL/PostgreSQL Driver** | **AWS SDK** (both AWS CLI and Terraform Providers use the SDK underneath) |
| **Wire Protocol** | Binary database TCP protocol (handshake, packet framing, auth) | **Stateless HTTPS + SigV4 signing** (canonical request, HMAC-SHA256, retries) |
| **Core Purpose** | Developers never craft raw TCP packets by hand | Developers never compute SigV4 signatures or retry loops by hand |

**Takeaway**: The CLI, SDK, and Terraform are not privileged backdoors. They are HTTP client wrappers that automatically **authenticate and sign API requests** for you.

---

## 2. Human Authentication: How It Evolved Over the Past Ten Years

Understanding enterprise IAM requires looking at how human access changed **over the past ten years**. It helps to keep two terms distinct:
* **Traditional approach** (neutral): the historical model built around IAM Users and static keys.
* **Legacy setups** (outdated): architectures that were once standard but now carry unnecessary operational and security debt.

### Three-Generation Comparison

| Dimension | Gen 1: Early Direct Keys (Deprecated) | Gen 2: Security Account + AssumeRole (Mainstream Over the Past Ten Years / Now Legacy Setups) | Gen 3: IAM Identity Center / SSO (Modern Standard) |
| :--- | :--- | :--- | :--- |
| **Where Identities Live** | IAM Users created directly inside every business account | IAM Users centralized in one dedicated Security/Identity account | **Zero IAM Users in business accounts**; federated with corporate IdP (Okta / Entra ID / Google Workspace) |
| **Credential Model** | Permanent AK/SK (`AKIA...`) with direct resource permissions | Permanent AK/SK (restricted to `sts:AssumeRole`) + cross-account temporary credentials | Sign in with company email via SSO; backend maps to an IAM Role and issues short-lived STS credentials (`ASIA...`) |
| **Policy Lifecycle** | Ad-hoc policies attached per user; hard to audit | Isolated via cross-account roles, but still requires managing IAM Users, key rotation, and MFA | Permission Sets managed as code, fully **version-controlled** (and **versioned** in Git) |
| **Offboarding Cost** | High: must hunt down users and keys across every account | Medium: remove user from the central security account, still carries static-key risk | **Instant**: disabling the corporate email revokes access across all AWS accounts |
| **Current Status** | Prohibited in production | **Legacy setups** (still seen in older orgs, avoided for new builds) | **Production default** |

In modern environments, IAM Roles and Permission Sets are defined in IaC and **version-controlled** in Git—every access change goes through code review instead of manual console clicks.

---

## 3. IAM Roles: Two-Way Authorization & Mandatory Trust Policies

Unlike an IAM User, an IAM Role has no permanent password or permanent access keys. It is a temporary identity governed by **two independent policy documents**:

```text
+-------------------------------------------------------------------------------+
|                                   IAM ROLE                                    |
|                                                                               |
|  1. Trust Policy (Resource-Based)          2. Permissions Policy (Identity)   |
|     API Field: AssumeRolePolicyDocument       Types: Managed + Inline         |
|     MANDATORY when creating a role            OPTIONAL (can be empty)         |
|     Answers: Who (Principal) can assume it?   Answers: What can it access?    |
+-------------------------------------------------------------------------------+
```

### 3.1 Trust Policy Is Mandatory; Permissions Policy Can Be Empty

When you create an IAM Role, AWS strictly requires `--assume-role-policy-document` (the Trust Policy). Without it, role creation fails. By contrast, you can create a role with **zero** permissions policies attached—callers can even assume it successfully, though any subsequent S3 or EC2 API call will fail with `AccessDenied`.

Always inspect both sides when auditing a role:

```bash
# 1. Inspect the Trust Policy (who can assume this role)
aws iam get-role \
  --role-name AppBackendRole \
  --query 'Role.AssumeRolePolicyDocument'

# 2. Inspect Permissions Policies (check BOTH managed and inline)
aws iam list-attached-role-policies --role-name AppBackendRole
aws iam list-role-policies --role-name AppBackendRole
```

### 3.2 Two-Way Authorization (Double-Lock)

For `sts:AssumeRole` to succeed (in cross-account access and same-account `:root` delegation), **both** sides must explicitly allow it:

1. **Caller side**: The caller must have permission to invoke `sts:AssumeRole` on the target Role ARN (via an IAM Identity Policy, or implicitly via the AWS compute platform).
2. **Target role side**: The role's Trust Policy (`AssumeRolePolicyDocument`) must explicitly allow that `Principal`.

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

If either side is missing, STS rejects the request immediately.

---

## 4. Why Internal AWS Services Need No Login — And What STS Keys Actually Do

Two misconceptions trip up engineers more than anything else in IAM:
1. Why don't EC2 instances or Lambda functions need a username/password or SSO flow?
2. What are the three temporary keys returned by `sts:AssumeRole` actually used for?

### 4.1 Platform-Verified Identity (No Login Screen Needed)

* **Humans operate outside AWS**: AWS has no way to know who is sitting at a laptop, so humans must first sign in through an external identity provider (SSO / IdP + MFA) to prove their identity before receiving role credentials.
* **EC2, EKS nodes, and Lambda run inside AWS**: AWS controls the underlying hypervisor and control plane. It already knows which Instance Profile is attached to an EC2 instance and which Execution Role is attached to a Lambda function. The platform verifies workload identity directly and executes `sts:AssumeRole` (and refreshes the credentials) automatically in the background.

> **Terminology Rule**: Applications, EC2 instances, and Lambda functions use STS temporary credentials to **authenticate and sign API requests**—they do not perform interactive user logins.

### 4.2 Credential Delivery: IMDSv2 vs. Container Environment Variables

AWS delivers automatically rotated STS credentials differently depending on the compute runtime, and the AWS SDK discovers them automatically through its default credential chain:

| Compute Runtime | Real-World Example | Delivery Mechanism | How the SDK Reads Credentials |
| :--- | :--- | :--- | :--- |
| **EC2 / EKS Nodes** | `kubelet` pulling container images from private ECR; EC2 app reading S3 | **IMDSv2** (`http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>`) | Issues a `PUT` to `/latest/api/token` for a session token, then `GET`s the temporary credentials and refreshes them before expiry |
| **AWS Lambda** | Function writing to DynamoDB or publishing to SQS | **Container Environment Variables** (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) | Injected by the Lambda runtime before invocation; picked up automatically by the AWS SDK |

*(Note: For pod-level least privilege on EKS, modern clusters decouple Pod permissions from the node role using EKS Pod Identity or IRSA.)*

### 4.3 Browser UI Login vs. STS Temporary Signing Keys

Do not confuse a Console login session with STS temporary credentials—they operate at completely different protocol layers:

| Dimension | AWS Console UI Login | STS Temporary Credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`) |
| :--- | :--- | :--- |
| **Artifact** | Browser **Session Cookie** | Three cryptographic strings (`ASIA...` + Secret + SessionToken) |
| **Statefulness** | Stateful web session | **Completely stateless** |
| **Actual Purpose** | Maintains an authenticated browser session for the web UI | **Not a login session** — short-lived cryptographic material used to **authenticate and sign API requests** with SigV4 |
| **On the Wire** | Sent automatically in the browser `Cookie` header | `SecretAccessKey` is never transmitted; it computes the HMAC-SHA256 signature in the `Authorization` header alongside `X-Amz-Security-Token` |

**Bottom line**: STS temporary keys are not a login session. They are short-lived signing passes for stateless HTTPS API calls.

---

## 5. Hands-On Lab: Verify AssumeRole & STS Credentials

You can reproduce this entire flow (creating a zero-permission user `dev-test`, trusting it from `AppBackendRole`, assuming the role, and proving the exported `ASIA...` environment variables work independently of `~/.aws/credentials`) using the companion lab files bundled with this post:

| File | Direct Download | View on GitHub |
| :--- | :--- | :--- |
| **Lab Script** | [lab-sts-test.sh](./lab-sts-test.sh) | [GitHub Source](https://github.com/GITLOGDEV/GITLOGDEV.github.io/blob/main/content/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/lab-sts-test.sh) |
| **Trust Policy** | [trust-policy.json](./trust-policy.json) | [GitHub Source](https://github.com/GITLOGDEV/GITLOGDEV.github.io/blob/main/content/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/trust-policy.json) |
| **Full Folder** | — | [Browse Bundle on GitHub](https://github.com/GITLOGDEV/GITLOGDEV.github.io/tree/main/content/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts) |

### Key Verified Takeaways
1. **Direct user call fails (`AccessDenied`):** `dev-test` has no identity policy allowing `s3:ListAllMyBuckets`, so `aws s3 ls --profile dev-test` is rejected immediately.
2. **Same-account explicit user trust works:** Because `AppBackendRole`'s `AssumeRolePolicyDocument` explicitly trusts `arn:aws:iam::123456789012:user/dev-test`, `aws sts assume-role` returns short-lived `ASIA...` credentials.
3. **Stateless STS env vars override `~/.aws/credentials`:** Once `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` are exported, `aws sts get-caller-identity` resolves to `arn:aws:sts::123456789012:assumed-role/AppBackendRole/ep01-lab` and `aws s3 ls` succeeds — even if `~/.aws/credentials` is moved or deleted.

```bash
# Run the lab (requires admin credentials to create/delete test IAM resources)
curl -sO https://999202.xyz/aws/iam/aws-iam-ep01-under-the-hood-roles-trust-policies-sts/lab-sts-test.sh
chmod +x lab-sts-test.sh
./lab-sts-test.sh

# Always clean up temporary IAM users and access keys afterwards
./lab-sts-test.sh --cleanup
```

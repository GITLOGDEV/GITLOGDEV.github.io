---
title: "AWS IAM Rarely Used Auth Patterns: IAM Roles Anywhere vs. sts:GetSessionToken (and the Full Role Map)"
date: 2026-11-29T07:52:00Z
categories: ["AWS", "Security", "DevOps"]
tags: ["AWS", "IAM", "IAM Roles Anywhere", "STS", "GetSessionToken", "AssumeRole", "MFA", "Certification"]
aliases: ["/posts/aws-iam-roles-anywhere-vs-getsessiontoken-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Where IAM Roles Anywhere (rolesanywhere:CreateSession) and sts:GetSessionToken sit in the full AWS IAM Role authentication map, why both are uncommon in modern cloud-native DevOps, and the exact distinctions AWS certification exams test."
---

## Official Documentation References
* [AWS IAM Roles Anywhere User Guide](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html)
* [AWS STS API Reference: `GetSessionToken`](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html)
* [AWS IAM User Guide: `Principal` JSON Policy Element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)

---

## 1. Where These Fit in the Complete AWS IAM Authentication Map

Every AWS IAM Role trust policy uses only **three fundamental `Principal` types** (`"AWS"`, `"Service"`, `"Federated"`). Across real-world engineering and AWS exams, all role and temporary-credential flows fall into the map below:

| Scenario | Who / Where | Mechanism | Trust `Principal` | Frequency in Modern Cloud-Native DevOps |
| :--- | :--- | :--- | :--- | :--- |
| **1. Human → AWS** | Individual IAM User (+ MFA) | `sts:AssumeRole` | `"AWS"` | High (or replaced by IAM Identity Center) |
| | Enterprise SSO (Okta, Entra ID, AD FS) | **SAML 2.0** (`sts:AssumeRoleWithSAML`) | `"Federated"` (SAML) | High (via IAM Identity Center) |
| | Legacy IAM User MFA token | **`sts:GetSessionToken`** | N/A (IAM User direct) | **Rare (Legacy)** |
| **2. External → AWS** | GitHub Actions, GitLab CI, web apps | **OIDC** (`sts:AssumeRoleWithWebIdentity`) | `"Federated"` (OIDC) | Very High |
| | On-prem / non-AWS servers (X.509 PKI) | **IAM Roles Anywhere** (`rolesanywhere:CreateSession`) | `"Service"` (`rolesanywhere.amazonaws.com`) | **Low (Hybrid/On-Prem only)** |
| **3. EKS Pod → AWS** | Classic EKS Pods | **IRSA** (cluster OIDC issuer) | `"Federated"` (EKS OIDC) | Very High |
| | Modern EKS Pods | **EKS Pod Identity** (`sts:AssumeRole`, `sts:TagSession`) | `"Service"` (`pods.eks.amazonaws.com`) | High (newer alternative to IRSA) |
| **4. AWS Compute → AWS** | Lambda, EC2, ECS (including Lambda → EKS) | Execution Role / Instance Profile (`sts:AssumeRole`) | `"Service"` (`lambda.amazonaws.com`, `ec2.amazonaws.com`) | Very High |

> **Rule of thumb for AWS-to-AWS workloads (e.g., Lambda calling EKS or Pods):** Workloads already running inside AWS use a **`"Service"` principal + `sts:AssumeRole`**, not OIDC or SAML.

---

## 2. At-a-Glance: IAM Roles Anywhere vs. `sts:GetSessionToken`

Both **IAM Roles Anywhere** and **`sts:GetSessionToken`** are uncommon in modern cloud-native DevOps work—you do not need to spend lab time testing either of them—though **IAM Roles Anywhere** appears regularly on AWS certification exams.

| Feature | IAM Roles Anywhere (`rolesanywhere:CreateSession`) | `sts:GetSessionToken` |
| :--- | :--- | :--- |
| **Real-World DevOps Usage** | **Low (Hybrid / On-Prem only)** | **Rare (Legacy setups)** |
| **AWS Exam Frequency** | **Medium-High** (common SAA / Security question) | **Low-Medium** (usually an exam distractor) |
| **Modern Replacement** | N/A (it *is* the modern replacement for static keys on-prem) | **IAM Identity Center (SSO)** + `sts:AssumeRole` |
| **Worth Testing in a Lab?** | No — requires setting up an X.509 Certificate Authority (PKI) | No — just know the concept |

---

## 3. IAM Roles Anywhere (`rolesanywhere:CreateSession`)

* **In real jobs:** You will typically only see this at traditional enterprises running hybrid infrastructure—such as on-premises data centers, factory/retail edge servers, or non-AWS VMs—that already manage an internal **X.509 PKI (Certificate Authority)** and want to eliminate hardcoded `AKIA...` IAM User access keys. If a company is 100% cloud-native on AWS, EKS, and GitHub Actions, you will rarely touch it.
* **On AWS exams:** Know the pattern cold. Whenever a scenario asks *"How should on-premises servers obtain temporary AWS credentials without storing long-term access keys?"*, **IAM Roles Anywhere** (using client X.509 certificates and a **Trust Anchor**) is the exact answer AWS expects.

### How the Trust & Credential Exchange Works

1. **Trust Anchor:** Registers your internal CA (or AWS Private CA) with IAM Roles Anywhere.
2. **Profile & IAM Role:** Maps an IAM Role whose trust policy trusts `rolesanywhere.amazonaws.com` (and scopes down to your Trust Anchor ARN via `aws:SourceArn` / `aws:SourceAccount`).
3. **Credential Helper (`rolesanywhere:CreateSession`):** The on-prem workload signs a request with its X.509 certificate + private key and receives temporary AWS STS credentials.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "rolesanywhere.amazonaws.com"
      },
      "Action": [
        "sts:AssumeRole",
        "sts:TagSession",
        "sts:SetSourceIdentity"
      ]
    }
  ]
}
```

*(Production trust policies should also include a `Condition` pinning `aws:SourceArn` to the canonical Trust Anchor ARN.)*

---

## 4. `sts:GetSessionToken` vs. `sts:AssumeRole`

* **In real jobs:** Almost obsolete. It only works with **IAM Users** (or root), which modern DevOps teams avoid creating in the first place. Today, engineers log in through **IAM Identity Center (SSO)** or assume roles directly rather than carrying static IAM User keys.
* **On AWS exams:** It mostly shows up to test whether you know the difference between `GetSessionToken` and `AssumeRole`:
  * **`sts:AssumeRole`** switches you into a **new IAM Role** with that role's permissions.
  * **`sts:GetSessionToken`** keeps your **existing IAM User's permissions** unchanged—it just issues temporary credentials tagged with `aws:MultiFactorAuthPresent: true` so a CLI user can satisfy an IAM policy condition requiring MFA (for example, before deleting an S3 bucket or terminating EC2 instances).

### CLI & Lifecycle Notes

```bash
aws sts get-session-token \
  --serial-number arn:aws:iam::123456789012:mfa/YourUserName \
  --token-code 123456
```

* Default duration for IAM Users is **12 hours** (`43200` seconds; configurable from 15 minutes up to 36 hours).
* Important caveat: credentials issued by `GetSessionToken` **cannot** call `sts:AssumeRole` (to chain into another role) or call IAM APIs unless MFA info is explicitly supplied—if you need a Role, call `sts:AssumeRole` directly with `--serial-number` and `--token-code` instead.

---

## 5. What to Focus On Instead

For hands-on labs, production setups, and technical interviews, keep your energy on the patterns that cover virtually everything in modern AWS infrastructure:

1. **`sts:AssumeRole`** — Cross-account access, AWS service roles (`ec2`, `lambda`, `ecs-tasks`), and MFA role switching.
2. **IAM Identity Center (SSO)** — Human access across multi-account AWS Organizations.
3. **OIDC Federation** — Keyless CI/CD pipelines (GitHub Actions, GitLab CI).
4. **EKS IRSA / EKS Pod Identity** — Least-privilege AWS credentials per Kubernetes `ServiceAccount`.

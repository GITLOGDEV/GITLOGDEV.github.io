---
title: "Amazon EKS IRSA & IAM OIDC Deep Dive: How It Works, Terraform v5 vs v6, and OIDC vs SAML"
date: 2026-11-29T07:34:00Z
categories: ["AWS", "Kubernetes", "Security", "DevOps"]
tags: ["AWS", "EKS", "IRSA", "IAM", "OIDC", "SAML", "Terraform", "Kubernetes"]
aliases: ["/posts/aws-eks-irsa-oidc-terraform-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "An engineering field guide to Amazon EKS IAM Roles for Service Accounts (IRSA): the 3 underlying AWS primitives behind enable_irsa, refactoring raw IAM resources to official modules with moved blocks, decoding AWS CLI vs Provider vs Module v5/v6 versions, and choosing between OIDC (workloads) and SAML (human SSO)."
---

## Official Documentation References
* [Amazon EKS User Guide: IAM Roles for Service Accounts (IRSA)](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)
* [Terraform Registry: `terraform-aws-modules/iam/aws`](https://registry.terraform.io/modules/terraform-aws-modules/iam/aws/latest)
* [GitHub: `terraform-aws-modules/terraform-aws-iam`](https://github.com/terraform-aws-modules/terraform-aws-iam)

---

## 1. What `enable_irsa = true` Actually Does Under the Hood

**IRSA** (**IAM Roles for Service Accounts**) lets an individual Kubernetes Pod obtain short-lived AWS STS credentials **without sharing permissions with the EC2 Worker Node IAM Role**.

Whether you configure it via Terraform modules, raw Terraform resources, `eksctl`, or the AWS Console, IRSA always comes down to **three underlying moving parts**:

```text
[1. EKS OIDC Provider]          aws_iam_openid_connect_provider (cluster issuer URL)
         │
         ▼  Trusted via sts:AssumeRoleWithWebIdentity
[2. Pod-Scoped IAM Role]        aws_iam_role + Trust Policy (:aud + :sub = system:serviceaccount:<ns>:<sa>)
         │
         ▼  Attached permissions (e.g. AmazonS3ReadOnlyAccess)
[3. Kubernetes ServiceAccount]  Annotated with eks.amazonaws.com/role-arn=<ROLE_ARN>
         │
         ▼  EKS Webhook injects AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN into Pod
[Pod Calls AWS STS]             Exchanges K8s JWT for temporary STS creds (ASIA... + SessionToken)
```

* Setting `enable_irsa = true` on `terraform-aws-modules/eks/aws` handles **Part 1** automatically (creating the cluster's IAM OIDC Identity Provider).
* You still create **Part 2** (the IAM Role + Policy for each workload) and **Part 3** (the Kubernetes `ServiceAccount` annotation).

---

## 2. Minimal EKS + IRSA Terraform Lab (and Refactoring Safely with `moved`)

Below is the verified minimal lab pattern from `irsa-test`: a 1-node EKS cluster with **no S3 permissions on the EC2 Node Role**, proving that only Pods bound to the annotated `ServiceAccount` can read S3.

### 2.1 Enable OIDC on the EKS Cluster (`v20.x`)

```hcl
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name    = var.cluster_name
  cluster_version = "1.35"

  # Part 1: Creates the IAM OIDC Identity Provider for the cluster
  enable_irsa = true

  vpc_id                   = module.vpc.vpc_id
  subnet_ids               = module.vpc.public_subnets
  control_plane_subnet_ids = module.vpc.public_subnets

  eks_managed_node_groups = {
    test_node = {
      name           = "irsa-test-node"
      instance_types = ["t4g.small"]
      ami_type       = "AL2023_ARM_64_STANDARD"
      min_size       = 1
      desired_size   = 1
      max_size       = 1
      subnet_ids     = module.vpc.public_subnets
    }
  }
}
```

### 2.2 Create the Pod IAM Role with `iam-role-for-service-accounts-eks` (`v5.x`)

Instead of hand-writing `data "aws_iam_policy_document"`, `aws_iam_role`, and `aws_iam_role_policy_attachment`, the official submodule builds the exact trust condition (`:aud = sts.amazonaws.com` and `:sub = system:serviceaccount:default:irsa-test-sa`) for you:

```hcl
module "irsa_test_s3_role" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.0"

  role_name = "${var.cluster_name}-s3-readonly-role"
  role_policy_arns = {
    s3 = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
  }

  oidc_providers = {
    eks = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["default:irsa-test-sa"]
    }
  }
}
```

If you initially created raw `aws_iam_role` / `aws_iam_role_policy_attachment` resources and later switch to the module, add Terraform `moved` blocks so Terraform transfers state instead of destroying and recreating the live IAM Role:

```hcl
moved {
  from = aws_iam_role.irsa_test_s3_readonly
  to   = module.irsa_test_s3_role.aws_iam_role.this[0]
}

moved {
  from = aws_iam_role_policy_attachment.irsa_test_s3_readonly
  to   = module.irsa_test_s3_role.aws_iam_role_policy_attachment.this["s3"]
}
```

### 2.3 End-to-End Pod Verification

Bind the IAM role to a Kubernetes `ServiceAccount` and verify that the Pod assumes the IRSA role rather than the EC2 Node Role:

```bash
kubectl -n default create serviceaccount irsa-test-sa
kubectl -n default annotate serviceaccount irsa-test-sa \
  eks.amazonaws.com/role-arn=<IRSA_ROLE_ARN>

# Verify Pod identity returns the IRSA role (not the EC2 node role)
kubectl -n default run irsa-pod --rm -it --restart=Never \
  --image=amazon/aws-cli \
  --overrides='{"spec":{"serviceAccountName":"irsa-test-sa"}}' \
  -- sts get-caller-identity

# Verify Pod-level S3 ReadOnly access succeeds
kubectl -n default run irsa-s3 --rm -it --restart=Never \
  --image=amazon/aws-cli \
  --overrides='{"spec":{"serviceAccountName":"irsa-test-sa"}}' \
  -- s3 ls
```

Pods using the unannotated `default` ServiceAccount have **no S3 access**, while Pods running as `irsa-test-sa` assume `arn:aws:iam::<ACCOUNT_ID>:role/irsa-test-cluster-s3-readonly-role`.

---

## 3. Decoding Versions: AWS CLI vs Provider vs Module (`v5.x` vs `v6.x`)

When working with Terraform IAM modules, four completely independent version numbers often appear side by side:

| Tool / Layer | Example | What It Actually Controls |
| :--- | :--- | :--- |
| **AWS CLI** | `aws-cli/2.37.1 Python/3.14.6` | Your local `aws` CLI binary (ships with its own bundled Python). Terraform does **not** invoke it. |
| **AWS Service Version** | EKS `1.35` | Control plane / managed runtime running inside AWS. |
| **Terraform Provider** | `required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }` | HashiCorp's Go plugin that translates HCL into AWS API calls (`>= 5.0.0, < 6.0.0`). |
| **Terraform Module** | `module "..." { source = "terraform-aws-modules/iam/aws//modules/...", version = "~> 5.0" }` | Reusable HCL wrapper authored on top of the AWS provider. |

### How `~> 5.0` vs `~> 6.0` Constraints Interact

* **`aws ~> 5.0` cannot use IAM module `v6.0+`:** `terraform-aws-modules/iam/aws` `v6.0.0+` declares `hashicorp/aws >= 6.0` in its `versions.tf`, which conflicts with `< 6.0`.
* **`aws ~> 6.0` technically passes `init` with IAM module `v5.x`:** The `v5` module's `versions.tf` only requires `hashicorp/aws >= 4.0` (no upper bound). However, `v5` modules were written for AWS provider v4/v5, so upgrading to `v6` modules alongside provider `v6` is safer in practice.

### Why `iam-assumable-role` & `iam-github-oidc-role` Disappeared in `v6.0.0`

In **`v6.0.0`** of `terraform-aws-modules/terraform-aws-iam`, the maintainers consolidated redundant single-role submodules into a unified **`modules/iam-role`** and renamed the EKS IRSA submodule:

| `v5.x` Submodule Name | `v6.0+` Replacement | Notes |
| :--- | :--- | :--- |
| `iam-assumable-role` | `iam-role` | Core IAM role + `trust_policy_permissions` |
| `iam-assumable-role-with-oidc` | `iam-role` (`enable_oidc = true`) | Generic OIDC role (GitLab, CircleCI, etc.) |
| `iam-github-oidc-role` | `iam-role` (`enable_github_oidc = true`) | GitHub Actions OIDC shortcut |
| `iam-assumable-roles-with-saml` | `iam-role` (`enable_saml = true`) | SAML 2.0 corporate SSO role |
| `iam-role-for-service-accounts-eks` | `iam-role-for-service-accounts` | EKS IRSA submodule (shortened name) |

**Crucial insight:** Only the Terraform HCL wrapper names and variables changed. Inside AWS itself, `v5` and `v6` create the **exact same underlying AWS IAM resources** (`aws_iam_role`, `assume_role_policy`, `aws_iam_role_policy_attachment`, `aws_iam_openid_connect_provider`). However, switching from a `v5` submodule to a `v6` submodule changes internal Terraform state addresses, so always review `terraform plan` and use `moved` blocks when migrating live roles.

---

## 4. Choosing the Right Federation: OIDC vs SAML 2.0

A common question when reading `modules/iam-role` examples is when to use **`enable_github_oidc`**, **`enable_oidc`**, or **`enable_saml`**.

### Why Modules Have a Dedicated `github-oidc` Flag (and Generic `oidc` for Everything Else)

* **`enable_github_oidc = true` (`iam-github-oidc-role` in `v5`):** GitHub Actions has a single fixed global issuer (`https://token.actions.githubusercontent.com`), fixed audience (`sts.amazonaws.com`), and standardized subject (`repo:org/repo:...`), so modules can hardcode safe defaults.
  * *Alternative:* Generic `iam-assumable-role-with-oidc` in `v5` produces the exact same AWS role for GitHub Actions too — just remember to pass `oidc_subjects_with_wildcards` (generates `StringLike`) instead of `oidc_fully_qualified_subjects` (`StringEquals`) whenever your subject contains `*`.
* **`enable_oidc = true` (GitLab, CircleCI, self-hosted CI):** Other platforms have per-org or self-hosted URLs (`gitlab.com`, `gitlab.company.com`, `oidc.circleci.com/org/<UUID>`) and custom `aud`/`sub` formats, so you pass `oidc_provider_urls`, `oidc_audiences`, and `oidc_subjects` explicitly.

### Is SAML Deprecated? When Should You Use It?

**No — SAML 2.0 is not deprecated** (it simply moved from `iam-assumable-roles-with-saml` into `iam-role` via `enable_saml = true` in `v6`). It solves a different problem than OIDC:

| | **OIDC (`sts:AssumeRoleWithWebIdentity`)** | **SAML 2.0 (`sts:AssumeRoleWithSAML`)** |
| :--- | :--- | :--- |
| **Token Format** | Lightweight JSON / **JWT** | **XML** Assertion (`saml-metadata.xml`) |
| **Primary Use Case** | **Workloads & automation** (EKS IRSA Pods, GitHub Actions, GitLab CI) | **Human enterprise SSO** (Okta, Microsoft Entra ID, AD FS, Google Workspace) |
| **Multi-User Pattern** | Scoped per repo/branch or per K8s `namespace:serviceaccount` | One `aws_iam_saml_provider` + shared team roles (`Admin`, `Developer`, `ReadOnly`) mapped to IdP groups |
| **Modern AWS Alternative** | **EKS Pod Identity** (for in-cluster EKS Pods) | **AWS IAM Identity Center** (central workforce SSO across AWS Organizations accounts) |

**Practical rule of thumb:**
* Building **EKS IRSA** or **GitHub Actions ECR pipelines**? Use **OIDC**.
* Connecting **hundreds of employees** from Okta/Entra ID to AWS without creating IAM Users? Use **AWS IAM Identity Center** (or **SAML 2.0** `enable_saml = true` if integrating directly at the IAM role level, managed in Terraform when you want GitOps/multi-account consistency).

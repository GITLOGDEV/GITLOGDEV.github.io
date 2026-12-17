---
title: "Amazon EKS Pod Identity vs. IRSA: Architecture, Terraform Module, and Live Verification"
date: 2026-12-03T08:50:00Z
categories: ["AWS", "Kubernetes", "Security", "DevOps"]
tags: ["AWS", "EKS", "Pod Identity", "IRSA", "IAM", "OIDC", "Terraform", "Kubernetes"]
aliases: ["/posts/aws-eks-pod-identity-vs-irsa-terraform-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "Hands-on comparison of Amazon EKS Pod Identity vs. IRSA: why Pod Identity eliminates aws_iam_openid_connect_provider via pods.eks.amazonaws.com and the eks-pod-identity-agent DaemonSet, Terraform module v1 vs v2 with moved blocks, live EKS 1.37 verification, and production Kubernetes version selection."
---

## Official Documentation References
* [Amazon EKS User Guide: EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
* [Terraform Registry: `terraform-aws-modules/eks-pod-identity/aws`](https://registry.terraform.io/modules/terraform-aws-modules/eks-pod-identity/aws/latest)
* Companion Guide: [Amazon EKS IRSA & IAM OIDC Deep Dive](/aws/eks/aws-eks-irsa-oidc-terraform-guide/)

---

## 1. Same Goal, Different Plumbing: IRSA vs. EKS Pod Identity

Both **IRSA** and **EKS Pod Identity** solve the same problem: giving individual Kubernetes Pods **short-lived AWS STS credentials** scoped to a `ServiceAccount`, instead of letting every pod share the EC2 Worker Node Instance Profile (`169.254.169.254`).

However, Pod Identity is **not** just a renamed wrapper around IRSA — the underlying trust model and runtime credential delivery path are completely different:

| Dimension | IRSA (`irsa-test`) | EKS Pod Identity (`pod-identity-test`) |
| :--- | :--- | :--- |
| **Cluster IAM Prerequisite** | Per-cluster **IAM OIDC Provider** (`enable_irsa = true`) | **No IAM OIDC Provider** (`enable_irsa = false`) |
| **In-Cluster Agent** | None (control-plane mutating webhook only) | **`eks-pod-identity-agent`** DaemonSet pod on every node |
| **IAM Trust Principal** | `"Federated": "<cluster_oidc_provider_arn>"` | `"Service": "pods.eks.amazonaws.com"` |
| **IAM Trust Action** | `sts:AssumeRoleWithWebIdentity` + `sub` condition (`system:serviceaccount:ns:sa`) | `sts:AssumeRole` + `sts:TagSession` (cluster-agnostic) |
| **Terraform Module** | `terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks` | `terraform-aws-modules/eks-pod-identity/aws` |
| **K8s Binding** | Annotation on `ServiceAccount`: `eks.amazonaws.com/role-arn=<ARN>` | **No SA annotation**; bound in AWS API via `aws_eks_pod_identity_association` |
| **Pod Env Vars Injected** | `AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE` | `AWS_CONTAINER_CREDENTIALS_FULL_URI` (`http://169.254.170.23/v1/credentials`) + `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` |
| **Who Fetches STS Creds** | Pod's AWS SDK calls `sts:AssumeRoleWithWebIdentity` directly | Local `eks-pod-identity-agent` calls `eks-auth:AssumeRoleForPodIdentity` for the pod |

```text
IRSA:
[Pod AWS SDK] ──(JWT from AWS_WEB_IDENTITY_TOKEN_FILE)──▶ [AWS STS: AssumeRoleWithWebIdentity]
                                                                 ▲ validates via IAM OIDC Provider

EKS Pod Identity:
[Pod AWS SDK] ──(HTTP 169.254.170.23 + projected token)──▶ [eks-pod-identity-agent DaemonSet] ──▶ [AWS eks-auth: AssumeRoleForPodIdentity]
                                                                                                         ▲ trusts Service: pods.eks.amazonaws.com
```

---

## 2. What `aws_iam_openid_connect_provider` Actually Is (and Why Pod Identity Drops It)

A common point of confusion when moving from IRSA to Pod Identity is: *"In IRSA, AWS already hosts the EKS OIDC URL — why did we still need `aws_iam_openid_connect_provider`?"*

1. **`aws_iam_openid_connect_provider` is NOT a running service or app.**
   It is just a **static configuration record (trust-registry entry) inside AWS IAM** storing 3 metadata values (`$0`/month):
   * **Issuer URL:** e.g., `https://oidc.eks.ap-southeast-2.amazonaws.com/id/<cluster-id>`
   * **Audience (`client_id_list`):** `sts.amazonaws.com`
   * **TLS Thumbprint:** HTTPS certificate fingerprint so IAM can verify the issuer's public signing keys (`jwks.json`)
2. **Why IRSA becomes painful at scale:**
   Even though EKS hosts that OIDC endpoint, AWS IAM treats it like an external OIDC issuer. Every new or recreated EKS cluster gets a **different OIDC URL**, forcing you to register a new IAM OIDC Provider and update every role's trust policy across clusters and accounts.
3. **How Pod Identity simplifies this:**
   Pod Identity treats EKS as an **internal AWS service** (`"Service": "pods.eks.amazonaws.com"`), just like `ec2.amazonaws.com` or `lambda.amazonaws.com`.
   * Your account needs **zero IAM OIDC Providers** (`OpenIDConnectProviderList: []`).
   * The exact same IAM Role can be reused across multiple clusters and accounts simply by creating `aws_eks_pod_identity_association` mappings.
   * AWS automatically attaches **session tags** (`eks-cluster-arn`, `kubernetes-namespace`, `kubernetes-service-account`, `kubernetes-pod-name`) via `sts:TagSession` for ABAC and CloudTrail auditing.

> **When you still need IRSA:** Workloads running on **EKS Fargate** (which do not run node DaemonSets like `eks-pod-identity-agent`) or legacy container images bundling old AWS SDKs that cannot read `http://169.254.170.23/v1/credentials`.

---

## 3. Minimal EKS `1.37` + Pod Identity Terraform Lab (and `moved` Refactoring)

### 3.1 Cluster Side: Disable IRSA and Enable `eks-pod-identity-agent`

In `module "eks"` (`terraform-aws-modules/eks/aws` `~> 20.0`), set `enable_irsa = false` and add the `eks-pod-identity-agent` EKS add-on (`before_compute = true` so it starts as soon as the node joins):

```hcl
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name    = var.cluster_name
  cluster_version = "1.37"

  # Intentionally disabled: EKS Pod Identity does NOT need an IAM OIDC provider
  enable_irsa = false

  vpc_id                   = module.vpc.vpc_id
  subnet_ids               = module.vpc.public_subnets
  control_plane_subnet_ids = module.vpc.public_subnets

  cluster_addons = {
    vpc-cni                = { most_recent = true, before_compute = true }
    coredns                = { most_recent = true }
    kube-proxy             = { most_recent = true }
    eks-pod-identity-agent = { most_recent = true, before_compute = true }
  }

  # Node IAM Role has NO S3 permissions — proves Pod Identity grants pod-only access
  eks_managed_node_groups = {
    test_node = {
      name           = "pod-id-test-node"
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

### 3.2 Role & Association: Standalone `eks-pod-identity` Module (`v1.x` vs `v2.x`)

Just as IRSA lives outside `module "eks"` in `terraform-aws-modules/iam`, Pod Identity has its own dedicated official module: **`terraform-aws-modules/eks-pod-identity/aws`**.

* **Version compatibility:** With `hashicorp/aws ~> 5.0` (and `eks ~> 20.0`), pin **`version = "~> 1.0"`** (`1.12.1`, requires `aws >= 5.30`). Version `2.x` (`2.12.0`) targets AWS provider `~> 6.0`.

```hcl
module "pod_identity_test_s3_role" {
  source  = "terraform-aws-modules/eks-pod-identity/aws"
  version = "~> 1.0"

  name            = "${var.cluster_name}-s3-readonly-role"
  use_name_prefix = false

  additional_policy_arns = {
    s3 = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
  }

  associations = {
    s3_test = {
      cluster_name    = module.eks.cluster_name
      namespace       = var.test_namespace
      service_account = var.test_service_account
    }
  }

  depends_on = [module.eks]
}
```

If you initially wrote raw `aws_iam_role`, `aws_iam_role_policy_attachment`, and `aws_eks_pod_identity_association` resources and migrate to the module afterward, add `moved` blocks so Terraform transfers state in-place without recreating the live role or association (`0 added, 0 destroyed`):

```hcl
moved {
  from = aws_iam_role.pod_identity_test_s3_readonly
  to   = module.pod_identity_test_s3_role.aws_iam_role.this[0]
}

moved {
  from = aws_iam_role_policy_attachment.pod_identity_test_s3_readonly
  to   = module.pod_identity_test_s3_role.aws_iam_role_policy_attachment.this["s3"]
}

moved {
  from = aws_eks_pod_identity_association.test_s3
  to   = module.pod_identity_test_s3_role.aws_eks_pod_identity_association.this["s3_test"]
}
```

---

## 4. Verified End-to-End Lab Results (EKS `v1.37.1`)

On the live `pod-identity-test-cluster` (`ap-southeast-2`, `v1.37.1-eks-9adbfea`):

1. **Cluster & Account Check:**
   * `eks-pod-identity-agent` DaemonSet pod is `1/1 Running` in `kube-system`.
   * `aws iam list-open-id-connect-providers` returns `OpenIDConnectProviderList: []` (no OIDC provider created).

2. **Create the Kubernetes `ServiceAccount` First (No Annotation Needed):**
   > **Important:** `terraform-aws-modules/eks-pod-identity/aws` only creates the **AWS-side** `aws_eks_pod_identity_association` mapping (`cluster_name` + `namespace` + `service_account` → `role_arn`). Neither the Pod Identity module nor the IRSA module creates the Kubernetes `ServiceAccount` inside the cluster — you still create the SA separately (via `kubectl`, Helm, ArgoCD, or `kubernetes_service_account`), and pods will fail to schedule (`serviceaccount "..." not found`) until it exists.

   ```bash
   # Plain ServiceAccount — NO eks.amazonaws.com/role-arn annotation required
   kubectl -n default create serviceaccount pod-id-test-sa
   ```

3. **Negative Control (`default` ServiceAccount → Node Role Only → Fails S3):**
   ```bash
   kubectl -n default run no-pod-id-s3 --rm --attach --restart=Never --image=amazon/aws-cli -- s3 ls
   ```
   ```text
   aws: [ERROR]: An error occurred (AccessDenied) when calling the ListBuckets operation:
   User: arn:aws:sts::<ACCOUNT_ID>:assumed-role/pod-id-test-node-eks-node-group-.../i-...
   is not authorized to perform: s3:ListAllMyBuckets
   ```

4. **Pod Identity Environment Variables Injected into `pod-id-test-sa` Pods:**
   ```bash
   kubectl -n default run pod-id-env --rm --attach --restart=Never \
     --image=amazon/aws-cli \
     --overrides='{"spec":{"serviceAccountName":"pod-id-test-sa"}}' \
     --command -- sh -c 'env | grep -E "^AWS_" | sort'
   ```
   ```text
   AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token
   AWS_CONTAINER_CREDENTIALS_FULL_URI=http://169.254.170.23/v1/credentials
   AWS_DEFAULT_REGION=ap-southeast-2
   AWS_REGION=ap-southeast-2
   AWS_STS_REGIONAL_ENDPOINTS=regional
   ```

5. **Positive Verification (`sts get-caller-identity` & `s3 ls`):**
   ```bash
   kubectl -n default run pod-id-sts --rm --attach --restart=Never \
     --image=amazon/aws-cli \
     --overrides='{"spec":{"serviceAccountName":"pod-id-test-sa"}}' \
     -- sts get-caller-identity --output json
   ```
   ```json
   {
       "UserId": "AROAUQ4UYSVRVBT2BHFYR:eks-pod-identi-pod-id-sts-30940f1d-a581-4ba1-b490-a9388649fc67",
       "Account": "311160247651",
       "Arn": "arn:aws:sts::311160247651:assumed-role/pod-identity-test-cluster-s3-readonly-role/eks-pod-identi-pod-id-sts-30940f1d-a581-4ba1-b490-a9388649fc67"
   }
   ```
   ```bash
   kubectl -n default run pod-id-s3 --rm --attach --restart=Never \
     --image=amazon/aws-cli \
     --overrides='{"spec":{"serviceAccountName":"pod-id-test-sa"}}' \
     -- s3 ls
   ```
   Lists the account's S3 buckets cleanly — proving Pod-level least-privilege isolation without any IAM OIDC Provider or `ServiceAccount` annotation.

---

## 5. Production Note: CKA Version (`1.37`) vs. Real EKS Clusters

The CKA exam tracks the newest upstream Kubernetes minor release (within 4–8 weeks of release, currently `v1.37`). That does **not** mean real production workloads must immediately upgrade to `1.37`:

| EKS Version (`ap-southeast-2`) | Support Tier | Standard Support Ends | Production Guidance |
| :--- | :--- | :--- | :--- |
| **`1.37`** | `STANDARD_SUPPORT` | `2027-12-01` | Great for **new greenfield clusters / CKA labs** once all add-ons & controllers are verified. |
| **`1.36`** | `STANDARD_SUPPORT` | `2027-08-02` | **Sweet spot for most production clusters (`N-1`)** — mature ecosystem compatibility + ~8 months standard support runway. |
| **`1.35`** | `STANDARD_SUPPORT` | `2027-03-27` | Fine for existing prod (`N-2`), plan next minor upgrade soon. |
| **`1.34` – `1.32`** | `EXTENDED_SUPPORT` | Expired (`2026-12-02` for `1.34`) | **Avoid in production** — incurs additional AWS EKS Extended Support hourly charges. |

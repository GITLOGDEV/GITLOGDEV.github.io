---
title: "AWS IAM Instance Profiles & EKS Node ECR Pulls: Architecture, ArgoCD GitOps Split, and Terraform/CLI/UI Setup"
date: 2026-11-29T02:02:00Z
categories: ["AWS", "Security", "DevOps", "Kubernetes"]
tags: ["AWS", "IAM", "Instance Profile", "EKS", "ECR", "ArgoCD", "Karpenter", "IMDS"]
aliases: ["/posts/aws-iam-instance-profile-eks-ecr-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A deep architectural breakdown of AWS IAM Instance Profiles in EKS: why kubelet (not ArgoCD or Pod IRSA) pulls ECR images, why EC2 requires an Instance Profile wrapper, how IMDS delivers temporary STS tokens even inside the same VPC/subnet, and complete Terraform, AWS CLI, and Console UI setup."
---

## Official Documentation References
* [AWS IAM User Guide: Using Instance Profiles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2_instance-profiles.html)
* [Amazon EC2 User Guide: IAM Roles for Amazon EC2 & IMDS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
* [Amazon EKS User Guide: Amazon EKS Node IAM Role](https://docs.aws.amazon.com/eks/latest/userguide/create-node-role.html)
* [AWS IAM User Guide: AmazonEC2ContainerRegistryReadOnly](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2ContainerRegistryReadOnly.html)

---

## 1. Who Pulls ECR Images in an EKS + ArgoCD Pipeline?

When deploying containers on Amazon EKS with GitOps, it is easy to assume ArgoCD or the Pod's `ServiceAccount` (OIDC / IRSA) pulls the container image from Amazon ECR. In reality, **neither ArgoCD nor the Pod's `ServiceAccount` pulls the container image**:

```text
1. GitHub Actions (GitHub OIDC)
   └─▶ Builds Docker image & pushes to ECR (sts:AssumeRoleWithWebIdentity)
   └─▶ Updates image tag in Git (e.g., k8s/deployment.yaml)

2. ArgoCD (GitOps Controller inside EKS)
   └─▶ Connects out to GitHub using a GitHub PAT / SSH key / GitHub App Secret
   └─▶ Syncs Kubernetes YAML manifests to the K8s API Server
   └─▶ Does NOT run docker pull or touch ECR for container images

3. EC2 Worker Node (kubelet + containerd on the host OS)
   └─▶ Pulls the container image from ECR before the Pod container starts
   └─▶ Authenticates using the EC2 Node Instance Profile (AmazonEC2ContainerRegistryReadOnly)
```

### Responsibility Split Across the Stack

| Action | Who Performs It | Authentication Mechanism |
| :--- | :--- | :--- |
| **Push** container image to ECR | GitHub Actions runner | **GitHub OIDC** (`sts:AssumeRoleWithWebIdentity`) |
| **Pull** YAML manifests from GitHub | ArgoCD `repo-server` Pod | Kubernetes `Secret` with **GitHub PAT** / SSH key (`argocd.argoproj.io/secret-type: repository`) |
| **Sync** YAML to EKS cluster | ArgoCD `application-controller` | Internal **Kubernetes `ServiceAccount` & RBAC** |
| **Pull** container image from ECR | **`kubelet` / `containerd` on EC2 node** | **EC2 Node Instance Profile** (`AmazonEC2ContainerRegistryReadOnly`) |
| **In-Pod** AWS API calls (S3, ALB, Karpenter) | Code inside a running Pod | **EKS OIDC / IRSA** (`ServiceAccount` JWT $\rightarrow$ `sts:AssumeRoleWithWebIdentity`) |

* **How ArgoCD connects to GitHub:** ArgoCD reads Kubernetes Secrets labeled `argocd.argoproj.io/secret-type: repository` containing your Git repository URL and GitHub Personal Access Token (PAT) or SSH Deploy Key—it does not use AWS OIDC to pull from GitHub.
* **When ArgoCD itself would need EKS OIDC (IRSA):** Only if ArgoCD fetches **OCI Helm charts stored in private ECR** rather than manifests in a Git repository. Standard container image pulls are always performed at the **node level** by `kubelet`.

---

## 2. What Is an Instance Profile & Why Does EC2 Require One?

Compared to OIDC roles or IAM users, an **EC2 instance requires one extra wrapper resource: an IAM Instance Profile**.

```text
IAM Role (Trusts ec2.amazonaws.com + attaches AmazonEC2ContainerRegistryReadOnly)
   ▲
   │ wrapped 1-to-1 inside
   │
IAM Instance Profile ──▶ attached to EC2 VM ──▶ IMDS (169.254.169.254) serves temp STS creds to kubelet
```

At the EC2 API level (`aws ec2 run-instances --iam-instance-profile`, `aws ec2 associate-iam-instance-profile`, or Terraform `aws_instance.iam_instance_profile`), **you cannot attach a bare IAM Role directly to an EC2 instance**—it must be wrapped inside an Instance Profile (`arn:aws:iam::111122223333:instance-profile/...`).

### Side-by-Side Comparison

| | IAM User | OIDC (GitHub Actions / Pod IRSA) | EC2 Worker Node (EKS) |
| :--- | :--- | :--- | :--- |
| **IAM Resource** | `IAM User` | `OIDC Provider` + `IAM Role` | `IAM Role` + **`Instance Profile`** |
| **Trust Policy Principal** | *(None — uses own keys)* | `"Federated": "...oidc-provider/..."` | `"Service": "ec2.amazonaws.com"` |
| **STS Action** | *(or `sts:AssumeRole`)* | `sts:AssumeRoleWithWebIdentity` | `sts:AssumeRole` (automatic via EC2) |
| **Credential Delivery** | Static `AKIA...` keys | Exchange signed **JWT** with STS | **IMDS** (`169.254.169.254`) inside the VM |
| **Needs Instance Profile?** | No | **No** | **Yes** |

* **Other AWS compute services:** AWS Lambda, ECS Tasks, and EKS Pods (IRSA) attach IAM Role ARNs directly without an Instance Profile. For **EKS Managed Node Groups**, you pass `--node-role` ARN to EKS, and AWS automatically manages the underlying EC2 Instance Profile for the Auto Scaling Group.
* **Console UI vs. CLI/Terraform:** When you create an EC2 Role in the **AWS Console UI** (choosing Use case: **EC2**), AWS silently creates a matching Instance Profile with the same name. In **Terraform** and **AWS CLI**, you see and manage `aws_iam_instance_profile` explicitly.

---

## 3. Why Same VPC / Same Subnet Still Needs Temporary STS Tokens

Even if your EC2 nodes and ECR PrivateLink VPC Interface Endpoint sit inside the **exact same VPC and subnet**, EC2 **still requires temporary STS credentials** to pull images:

1. **VPC / Subnet = Network path only.** PrivateLink keeps packets on AWS's private backbone instead of the public internet, but it does not bypass IAM.
2. **IAM = Authorization on every API call.** ECR is deny-by-default and requires a valid SigV4-signed request to `ecr:GetAuthorizationToken` before returning a 12-hour Docker registry token.

### How EC2 "Logs In" First Before `AssumeRole`

Human `sts:AssumeRole` requires an existing AWS identity first. On EC2, **the AWS EC2 Control Plane (`ec2.amazonaws.com`) itself** performs that initial authentication at the hypervisor layer:

```text
1. Role Trust Policy trusts "Service": "ec2.amazonaws.com"
2. AWS EC2 infrastructure automatically calls sts:AssumeRole and rotates temp STS credentials
3. EC2 exposes those rotating creds on the VM's link-local IMDSv2 endpoint:
   http://169.254.169.254/latest/meta-data/iam/security-credentials/<RoleName>
4. kubelet / AWS CLI reads IMDS and signs ecr:GetAuthorizationToken -> pulls ECR image
```

### Why `sts:AssumeRole` Is Not Called OIDC

* **`sts:AssumeRole`** is an **AWS-internal API** using AWS SigV4 signatures (IAM User, IAM Role, or `ec2.amazonaws.com`). No external identity standard or JWT is involved.
* **OIDC (OpenID Connect)** is the **open external identity standard** (Issuer URL + `/.well-known/openid-configuration` + `/.well-known/jwks` + signed **JWT**) used by external systems like GitHub Actions or Kubernetes Pods via **`sts:AssumeRoleWithWebIdentity`**.

---

## 4. Production Implementation: Terraform, AWS CLI & Console UI

### Method A: Terraform (EKS Managed Node Groups + Karpenter)

In a production EKS stack using `terraform-aws-modules/eks/aws`:

```hcl
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name = var.cluster_name

  eks_managed_node_groups = {
    system_core = {
      name           = "system-core-group"
      capacity_type  = "ON_DEMAND"
      instance_types = ["t4g.medium"]

      # The module automatically creates the EC2 IAM Role + Instance Profile and attaches:
      #   - AmazonEKSWorkerNodePolicy
      #   - AmazonEC2ContainerRegistryReadOnly (ECR image pull)
      #   - AmazonEKS_CNI_Policy
      # Add extra policies here as needed:
      iam_role_additional_policies = {
        AmazonSSMManagedInstanceCore = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
      }
    }
  }
}

module "karpenter" {
  source  = "terraform-aws-modules/eks/aws//modules/karpenter"
  version = "~> 20.0"

  cluster_name = module.eks.cluster_name

  # Creates KarpenterNodeRole-<cluster_name> + aws_iam_instance_profile + attaches ECR ReadOnly
  node_iam_role_name            = "KarpenterNodeRole-${var.cluster_name}"
  node_iam_role_use_name_prefix = false

  node_iam_role_additional_policies = {
    AmazonSSMManagedInstanceCore = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
  }
}
```

Then in Karpenter's `EC2NodeClass` manifest, reference that Node Role so dynamically provisioned Spot/On-Demand EC2 nodes receive its Instance Profile:

```yaml
apiVersion: karpenter.k8s.aws/v1
kind: EC2NodeClass
metadata:
  name: default
spec:
  amiFamily: AL2023
  role: "KarpenterNodeRole-my-eks-cluster"
```

### Method B: AWS CLI

1. **Create the EC2 Trust Policy and IAM Role:**
   ```bash
   AWS_PROFILE=my-sso-admin-profile
   NODE_ROLE_NAME=MyEKSNodeRole

   cat << 'EOF' > ec2-trust-policy.json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "Service": "ec2.amazonaws.com"
         },
         "Action": "sts:AssumeRole"
       }
     ]
   }
   EOF

   aws iam create-role \
     --role-name "$NODE_ROLE_NAME" \
     --assume-role-policy-document file://ec2-trust-policy.json \
     --profile "$AWS_PROFILE"
   ```

2. **Attach the Mandatory EKS Node Policies (Including ECR Pull):**
   ```bash
   aws iam attach-role-policy --role-name "$NODE_ROLE_NAME" \
     --policy-arn arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy \
     --profile "$AWS_PROFILE"

   aws iam attach-role-policy --role-name "$NODE_ROLE_NAME" \
     --policy-arn arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly \
     --profile "$AWS_PROFILE"

   aws iam attach-role-policy --role-name "$NODE_ROLE_NAME" \
     --policy-arn arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy \
     --profile "$AWS_PROFILE"

   aws iam attach-role-policy --role-name "$NODE_ROLE_NAME" \
     --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore \
     --profile "$AWS_PROFILE"
   ```

3. **Create and Bind the Instance Profile** *(for standalone EC2 / Launch Templates)*:
   ```bash
   aws iam create-instance-profile \
     --instance-profile-name "$NODE_ROLE_NAME" \
     --profile "$AWS_PROFILE"

   aws iam add-role-to-instance-profile \
     --instance-profile-name "$NODE_ROLE_NAME" \
     --role-name "$NODE_ROLE_NAME" \
     --profile "$AWS_PROFILE"
   ```

4. **Verify Existing EKS Node Roles & Instance Profiles:**
   ```bash
   # Find the Node Role ARN for an EKS Managed Node Group
   aws eks describe-nodegroup \
     --cluster-name my-eks-cluster \
     --nodegroup-name system-core-group \
     --query 'nodegroup.nodeRole' \
     --output text \
     --profile "$AWS_PROFILE"

   # List attached policies (confirm AmazonEC2ContainerRegistryReadOnly is present)
   aws iam list-attached-role-policies \
     --role-name "$NODE_ROLE_NAME" \
     --profile "$AWS_PROFILE"

   # List Instance Profiles wrapping the Role
   aws iam list-instance-profiles-for-role \
     --role-name "$NODE_ROLE_NAME" \
     --profile "$AWS_PROFILE"
   ```

### Method C: AWS Console UI

1. **Create the Role & Auto-Generated Instance Profile:**
   * Open **IAM Console** $\rightarrow$ **Roles** $\rightarrow$ **Create role**.
   * **Trusted entity type:** **AWS service** $\rightarrow$ **Use case:** **EC2** $\rightarrow$ **Next**.
   * Search and attach:
     * `AmazonEKSWorkerNodePolicy`
     * `AmazonEC2ContainerRegistryReadOnly`
     * `AmazonEKS_CNI_Policy`
     * `AmazonSSMManagedInstanceCore` *(optional, for SSM Session Manager)*
   * Name the role `MyEKSNodeRole` and click **Create role** (the Console automatically creates a matching Instance Profile with the same name).
2. **Inspect on Running Nodes:**
   * **EKS Console:** **Clusters** $\rightarrow$ your cluster $\rightarrow$ **Compute** $\rightarrow$ select a Node Group to view its **Node IAM role**.
   * **EC2 Console:** **Instances** $\rightarrow$ select any worker node $\rightarrow$ **Security** tab $\rightarrow$ **IAM Role** to jump directly to the attached Instance Profile's Role and policies.

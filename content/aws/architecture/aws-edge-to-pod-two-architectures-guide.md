---
title: "AWS End-to-End Traffic & Identity Architecture: From Route 53, CloudFront, WAF, and ALB to EKS Pods (Plus L7 vs. L4 Gateway Patterns)"
date: 2026-11-29T02:38:00Z
categories: ["architecture", "aws", "devops", "kubernetes"]
tags: ["AWS", "Architecture", "Route 53", "CloudFront", "WAF", "ALB", "NLB", "Global Accelerator", "EKS", "IRSA", "IAM"]
aliases: ["/posts/aws-edge-to-pod-two-architectures-guide/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "The architectural essence of how user requests and AWS identities connect end-to-end: Route 53 as a DNS phonebook, how CloudFront discovers and secures an ALB without IAM, avoiding DNS origin loops, how EKS Pods authenticate to AWS APIs (IRSA vs. IMDSv2 fallback), and when software uses L7 CloudFront+ALB vs. L4 Global Accelerator+NLB."
---

## Official Documentation References
* [Amazon CloudFront: Using Amazon S3 and Custom Origins (ALB)](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistS3AndCustomOrigins.html)
* [Amazon CloudFront: Restricting Access to an Application Load Balancer](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/restrict-access-to-load-balancer.html)
* [Amazon EKS: IAM Roles for Service Accounts (IRSA)](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)
* [Elastic Load Balancing: ALB vs. NLB Comparison](https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/what-is-load-balancing.html)

---

## The Essence at a Glance

When designing a real-world system on AWS, engineers often blur **DNS**, **HTTP edge proxies**, **authentication boundaries**, and **Layer 7 vs. Layer 4 transport**. Separating those layers makes the entire architecture click:

1. **Route 53 is only a DNS phonebook** — packets do not flow *through* Route 53.
2. **CloudFront → S3 uses IAM (OAC + SigV4), while CloudFront → ALB does NOT use IAM** — it uses HTTPS plus network/header locks.
3. **CloudFront finds the ALB via a dedicated Origin DNS name** — never reuse the CloudFront public domain as its own Origin, or you create a DNS loop.
4. **Inside EKS, Pods authenticate outward to AWS APIs via IRSA (`AssumeRoleWithWebIdentity`) or Node IMDSv2 fallback (`hop_limit = 2`)**.
5. **AWS edge architectures split into two core patterns** — **Layer 7 (`CloudFront + WAF + ALB`)** for web/standard mobile APIs + caching, and **Layer 4 (`Global Accelerator + NLB`)** for persistent TCP/UDP real-time gateways.

---

## 1. The Full Layer 7 Request Path: Browser → Route 53 → CloudFront → WAF → ALB → EKS → Data Tier

```text
Browser / Mobile App
  │
  │  1. DNS Query (Out-of-Band): "What IP is app.example.com?"
  ├──▶ Route 53 (DNS Phonebook ONLY — Alias to CloudFront)
  │    Returns nearest CloudFront Edge IP
  │
  │  2. HTTPS (TLS 1.3 terminates at Edge)
  ▼
CloudFront Edge POP
  │
  │  3. Edge Security Gate (runs BEFORE cache & origin routing)
  ▼
AWS WAF v2 (scope = CLOUDFRONT, us-east-1)
  │  Drops SQLi / XSS / Rate-Limit / Bot traffic (HTTP 403)
  │
  ├── Static files (/*, /assets/*)
  │     └─▶ S3 Bucket (Private) via OAC [IAM SigV4 + Bucket Policy]
  │
  └── Dynamic API (/api/*)
        │  4. HTTPS to dedicated Origin DNS (e.g. origin-alb.example.com)
        ▼
      Application Load Balancer (ALB, L7)
        │  Locked down via CloudFront Prefix List / X-Origin-Verify / VPC Origin
        │  (+ Optional REGIONAL WAF if ALB is accessed directly)
        │
        │  5. Target-Type: IP (Direct VPC ENI -> Pod IP, zero NodePort hop)
        ▼
      EKS Pod (App Container)
        │
        ├── 6a. AWS Service APIs (HTTPS + SigV4)
        │     └─▶ Secrets Manager, S3, SQS, CloudWatch
        │         Authenticated via EKS Pod Identity / IRSA / IMDSv2
        │
        └── 6b. VPC Data Tier (Private Subnets + Security Groups)
              ├── ElastiCache Valkey (TCP 6379, TLS — Sub-ms Read Cache)
              └── RDS Proxy (Connection Pool) ──▶ RDS PostgreSQL (TCP 5432, Private)
```

### Key Mechanics People Often Miss

* **Route 53 sits out-of-band:** Once DNS returns the Edge IP (or ALB IP), the browser disconnects from DNS and connects directly over TCP/TLS to CloudFront or the ALB.
* **How CloudFront knows where the ALB is:** You configure the ALB as a Custom Origin (`origin.domain_name`) inside the CloudFront distribution and bind a Cache Behavior (such as `/api/*`) to that `target_origin_id`.
* **Avoid the CloudFront Origin DNS Loop:**
  * If Route 53 points `payment.example.com` $\rightarrow$ **ALB**, setting CloudFront's Origin to `payment.example.com` works temporarily.
  * The moment you switch Route 53 to point `payment.example.com` $\rightarrow$ **CloudFront**, having CloudFront's Origin still set to `payment.example.com` causes CloudFront to resolve itself and loop (`502` / `403`).
  * **Rule:** Always use **two distinct hostnames** — one public domain pointing to CloudFront (`payment.example.com`), and one origin hostname pointing to the ALB (either the raw `*.elb.amazonaws.com` DNS name or a dedicated subdomain like `origin-alb.example.com`).
* **`Host` Header Routing on ALB Ingress:** By default, if CloudFront does not forward the viewer `Host` header to the Origin, CloudFront sends the Origin's `domain_name` as `Host`. Make sure your Kubernetes `Ingress` host rules match what the ALB receives (or configure the Origin Request Policy appropriately).

---

## 2. Two Different Security Models: CloudFront → S3 vs. CloudFront → ALB

A common question is: *"If CloudFront needs an S3 Bucket Policy to read from S3, does CloudFront also need IAM to talk to an ALB?"*

**No.** IAM is for calling **AWS Service APIs**, not forwarding HTTP traffic to a load balancer:

| Traffic Hop | Uses IAM / STS / SigV4? | How Access Is Restricted in Production |
| :--- | :--- | :--- |
| **CloudFront → Private S3** | **Yes (OAC + SigV4)** | CloudFront signs `s3:GetObject` requests with Origin Access Control (`sigv4`). S3 verifies the `cloudfront.amazonaws.com` service principal and `AWS:SourceArn` condition in the Bucket Policy. |
| **CloudFront → ALB** | **No** | Standard HTTPS (`TLSv1.2+`). Lock down direct ALB bypasses using: **(1)** ALB Security Group allowing only AWS's `com.amazonaws.global.cloudfront.origin-facing` Managed Prefix List, **(2)** a secret `X-Origin-Verify` custom header checked by ALB listener rules/WAF, or **(3)** **CloudFront VPC Origins** with an `internal` ALB. |
| **WAF Placement Note** | *(L7 HTTP Rules)* | CloudFront WAF requires `scope = "CLOUDFRONT"` in `us-east-1`; ALB WAF uses `scope = "REGIONAL"` in the workload region. If Route 53 points straight to an ALB, Regional WAF sits at the ALB instead of CloudFront. |

---

## 3. Inside EKS: How Pods Authenticate to Other AWS APIs

Once an incoming user request arrives at a backend Pod (or inside infrastructure controllers like Karpenter, AWS Load Balancer Controller, or External Secrets Operator), the Pod often needs to call AWS APIs (`SecretsManager`, `S3`, `RDS`, `EC2`, `CloudWatch`).

Notice your application code uses the standard AWS SDK **without hardcoded access keys**. The SDK walks its default credential provider chain:

1. **IRSA (IAM Roles for Service Accounts — Recommended Per-Pod Isolation)**
   * EKS enables an OIDC Provider (`enable_irsa = true`).
   * A Kubernetes `ServiceAccount` carries the annotation `eks.amazonaws.com/role-arn: arn:aws:iam::<acct>:role/<app-role>`.
   * EKS projects a short-lived signed JWT into `/var/run/secrets/eks.amazonaws.com/serviceaccount/token` and injects `AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE`.
   * The AWS SDK calls `sts:AssumeRoleWithWebIdentity`, and IAM's Trust Policy checks both `aud = "sts.amazonaws.com"` and `sub = "system:serviceaccount:<namespace>:<sa-name>"`.
2. **EKS Pod Identity (Modern Alternative)**
   * Uses the `eks-pod-identity-agent` DaemonSet (`AWS_CONTAINER_CREDENTIALS_FULL_URI`) to associate ServiceAccounts with IAM Roles via the EKS API without managing per-cluster OIDC providers.
3. **Node IAM Role / Instance Profile Fallback (IMDSv2 `hop_limit = 2`)**
   * If an AWS Organizations SCP denies `iam:CreateOpenIDConnectProvider` (forcing `enable_irsa = false`), Pods cannot use IRSA OIDC tokens.
   * Because EKS managed node groups default IMDSv2 to `http_put_response_hop_limit = 2` (2 hops: Pod $\rightarrow$ host bridge $\rightarrow$ EC2 host), Pods fall back to querying `169.254.169.254` and assume the EC2 Node's Instance Profile role.
   * **Trade-off:** Every Pod on the node shares the node role's permissions, so IRSA or EKS Pod Identity should be preferred whenever allowed.

### Quick Summary of Identity Boundaries Across the Entire Flow

| Layer / Actor | Identity Mechanism | Purpose |
| :--- | :--- | :--- |
| **User → CloudFront / ALB** | **None (Public HTTPS / TLS)** | Serve web/mobile traffic (or app-level JWT/OAuth for user login) |
| **CloudFront → S3** | **OAC (`SigV4` + Bucket Policy)** | Keep S3 private while allowing CloudFront edge reads |
| **CloudFront → ALB** | **Prefix List / Secret Header / VPC Origin** | Prevent attackers from bypassing CloudFront + Edge WAF |
| **EC2 Node (`kubelet`) → ECR** | **EC2 Node Instance Profile (IMDSv2)** | Node daemon pulls Docker container images |
| **EKS Pod → AWS APIs** | **EKS Pod Identity / IRSA (`AssumeRoleWithWebIdentity`) / IMDSv2** | Pod calls `SecretsManager`, `S3`, `SQS`, `CloudWatch`, etc. over HTTPS + SigV4 |
| **EKS Pod → Valkey / RDS Proxy → RDS** | **VPC Private Subnets + Security Groups (+ Secrets Manager / IAM DB Auth)** | Pod reads/writes ElastiCache Valkey (`6379`) and PostgreSQL (`5432`) inside private subnets |

---

## 4. Two Fundamental AWS Edge Architectures: Layer 7 vs. Layer 4

Across the software industry, almost every client-to-AWS architecture falls into one of two patterns — or combines both side by side:

### Pattern 1: Layer 7 (HTTP / HTTPS) — Web Apps, APIs & Media

```text
Web / Standard Mobile App
  └─▶ Route 53 ─▶ CloudFront (+ Edge WAF) ─▶ ALB ─▶ EKS Pods (HTTP / REST / GraphQL / gRPC / WSS)
```

* **Used by:** SaaS web platforms, e-commerce, news/media, and standard mobile apps (including Netflix video chunks, Instagram feeds, and typical REST/gRPC APIs).
* **Strengths:** Edge caching of static files and APIs, full L7 WAF inspection (SQLi, XSS, rate limiting, bots), TLS termination, and HTTP host/path routing (`/api/*`, `/ws`).

### Pattern 2: Layer 4 (TCP / UDP / QUIC) — Persistent Real-Time & Weak-Network Gateways

```text
Super-App Core SDK / Game / IoT Client
  └─▶ AWS Global Accelerator ─▶ NLB (L4) ─▶ EKS Custom Socket Gateway (Binary TCP / QUIC / MQTT)
```

* **Used by:** Instant messaging & super-app mobile gateways (e.g., WeChat/Taobao/Douyin persistent channels), multiplayer game servers, live-stream bullet chat, VoIP, and IoT fleets.
* **Strengths:** Maintains long-lived multiplexed TCP/UDP/QUIC sockets, recovers faster on weak mobile networks (elevators/subways), avoids repeated TLS handshakes, and enables true binary server push without HTTP polling.
* **Important trade-off:** No CloudFront HTTP caching or L7 WAF inspection on raw TCP/UDP packets (DDoS protection relies on L3/L4 AWS Shield + Global Accelerator Anycast absorption).

### How Large Apps Combine Both

Even massive mobile super-apps rarely choose exclusively L4 or L7:
* **80–90% of bandwidth** (images, short videos, JS/Mini-Program bundles, normal queries) still runs over **Pattern 1 (`HTTPS -> CDN/CloudFront + WAF -> ALB/S3`)**.
* **Latency-critical control & push channels** (chat messages, live updates, real-time state) run over **Pattern 2 (`TCP/QUIC -> Global Accelerator -> NLB`)** — or WebSockets (`/ws`) over ALB for browser-first real-time dashboards.
* And once traffic reaches the backend Pods in EKS, **both architectures use the exact same Pod-to-AWS IAM identity layer**.

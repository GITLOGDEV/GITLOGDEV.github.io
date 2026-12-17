---
title: "AWS CloudFront & WAF Production Architecture: Edge Caching, Dynamic API Routing, and the 19ms vs 1180ms Physical Latency Reality"
date: 2026-11-11T13:45:00Z
categories: ["architecture", "aws", "devops"]
tags: ["AWS", "CloudFront", "CDN", "WAF", "Architecture", "DevOps"]
aliases: ["/posts/aws-cloudfront-production-architecture/"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "An in-depth, battle-tested production guide to AWS CloudFront and AWS WAF: demystifying dual-origin architectures (S3 OAC + ALB APIs), measuring real-world trans-Pacific undersea latency (19ms vs 1180ms), exploring why Route 53 returns Anycast public IPs, understanding in-process WAF memory hooks vs TCP/IP, and why even single-country domestic architectures (like Germany) strictly mandate CloudFront."
---

When infrastructure and DevOps engineers first encounter **AWS CloudFront**, it is frequently treated as a simple "static file accelerator for S3." But in high-scale enterprise and FinTech banking platforms (such as N26, Wise, or Stripe), CloudFront serves a far more critical role: it acts as the **global perimeter gateway, DDoS shield, and dynamic reverse proxy** that shields regional backends from global Internet chaos.

Recently, while evaluating a 7-tier cloud-native payment infrastructure—with backend compute pods and Amazon S3 located in **AWS Sydney (`ap-southeast-2`)** and active client browsers visiting from **San Jose, California**—we conducted a series of real-world physical latency benchmarks and architectural deep-dives.

The results, configuration patterns, and underlying networking mechanics reveal fundamental insights into how modern cloud edge architectures truly operate.

---

## 1. The Physical Reality: Trans-Pacific Undersea Cables vs. Local Edge PoPs

A foundational question in content delivery is: *Why does CloudFront matter for static media?*

To answer this without simulation or mocks, we created a side-by-side **Digital Bank Card Picture Loading Benchmark**:
* **Asset**: A 5,714-byte high-fidelity digital debit card vector asset (`bank-card.svg`).
* **Origin Location**: AWS Sydney, Australia (`ap-southeast-2`).
* **Visitor Location**: San Jose, California (US West).

We measured the download completion time directly inside the browser using the high-precision `performance.now()` Resource Timing API across two physical endpoints:

```text
[ Sample Test from San Jose Browser ]
---------------------------------------------------------------------------------------------------------
Endpoint A (CloudFront Edge SFO53): 19 ms    [Hit from cloudfront | SFO53-P9]
Endpoint B (Direct Sydney Origin)  : 1180 ms  [No CDN | Trans-Pacific Undersea Cable]
Physical Speedup                   : 62.1x Faster!
---------------------------------------------------------------------------------------------------------
```

```mermaid
flowchart TD
    subgraph VISITOR["Client Browser (San Jose, California)"]
        BROWSER["Web Browser<br/>(performance.now() Timers)"]
    end

    subgraph PATH_CF["Path A: CloudFront Edge (19ms)"]
        CF_POP["CloudFront Edge PoP<br/>(SFO53-P9 - San Jose / SF Bay Area)"]
        CF_MEM["NVMe SSD & Memory Cache<br/>(x-cache: Hit from cloudfront)"]
        CF_POP --> CF_MEM
    end

    subgraph PATH_SYDNEY["Path B: Direct Sydney Origin (400ms ~ 1180ms)"]
        US_GW["US West Coast International Gateway"]
        CABLE["Trans-Pacific Undersea Fiber Cables<br/>(Physical Distance: 12,000 km x 2 = 24,000 km)"]
        SYD_ALB["AWS ALB Ingress (Sydney ap-southeast-2)"]
        BACKEND_POD["EKS Compute Pod (ap-southeast-2b)"]
        
        US_GW --> CABLE --> SYD_ALB --> BACKEND_POD
    end

    BROWSER -->|"Local Fiber ~50 km (19ms)"| CF_POP
    BROWSER -->|"Cross-Ocean Transmission ~24,000 km (1180ms)"| US_GW
```

### Why Did Sydney Origin Fluctuate from 400ms to 1180ms?

1. **The Physical Speed-of-Light Limit**: Light inside silica optical fiber travels at approximately 200,000 km/s (roughly two-thirds the speed of light in vacuum, c). For a trans-Pacific round trip between San Jose and Sydney (24,000 km), pure optical propagation alone incurs a hard minimum latency floor of at least 120 ms.
2. **Public Internet Congestion (Internet Weather)**: When querying the Sydney endpoint directly with cache-busting headers (`Cache-Control: no-store`), it forces raw trans-Pacific transmission. Any international gateway queuing, BGP route flapping, or single TCP packet drop triggers retransmission across a 140 ms RTT window, causing latency to spike from 400 ms up to 1180 ms.
3. **The Edge Solution**: CloudFront caches the identical 5,714-byte file at the Bay Area PoP (`SFO53`). The response header proves edge termination:
   ```http
   x-cache: Hit from cloudfront
   x-amz-cf-pop: SFO53-P9
   server-timing: cdn-downstream-fbl;dur=1
   ```
   The First Byte Latency (`dur=1`) is literally 1 millisecond.

---

## 2. Decoupled Dual-Origin Architecture: S3 Media + ALB APIs

In enterprise systems, CloudFront is rarely pointed at just one origin. The gold standard is a **Single-Domain Dual-Origin Architecture**, eliminating CORS issues entirely.

In a production distribution, we configure two distinct origins behind one distribution domain:
1. `production-frontend-spa.s3.ap-southeast-2.amazonaws.com` (S3 Bucket)
2. `api.yourbank.example.com` (AWS Application Load Balancer)

```text
+---------------------+-------------------------------+-------------------------+----------------------+
| Precedence          | Path Pattern                  | Target Origin           | Cache Policy         |
+---------------------+-------------------------------+-------------------------+----------------------+
| 0                   | /edge-health.json             | S3 Bucket               | CachingDisabled      |
| 1                   | /static-media/*               | S3 Bucket (OAC SigV4)   | 24h Edge Cache       |
| 2                   | /api/*                        | ALB-API-Backend         | CachingDisabled      |
| 3 (Default)         | Default (*)                   | S3 Bucket               | SPA Fallback         |
+---------------------+-------------------------------+-------------------------+----------------------+
```

### Security: S3 Origin Access Control (OAC)
The S3 bucket is **100% private**. Direct public requests to the S3 bucket URL return `403 Forbidden`:
```bash
curl -sI https://production-frontend-spa.s3.ap-southeast-2.amazonaws.com/static-media/bank-card.svg
# HTTP/1.1 403 Forbidden
```
Only CloudFront can read from the bucket, authenticated via **Origin Access Control (OAC)** using AWS SigV4 cryptographic signatures. The S3 bucket policy strictly permits:
```json
{
  "Version": "2012-10-17",
  "Statement": {
    "Sid": "AllowCloudFrontServicePrincipalReadOnly",
    "Effect": "Allow",
    "Principal": { "Service": "cloudfront.amazonaws.com" },
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::production-frontend-spa/*",
    "Condition": {
      "StringEquals": {
        "AWS:SourceArn": "arn:aws:cloudfront::123456789012:distribution/E1A2B3C4D5E6F7"
      }
    }
  }
}
```

---

## 3. Dynamic API Acceleration: Why Route APIs Through CloudFront?

A common developer myth is: *"CloudFront is only for static files. Dynamic APIs cannot be cached, so routing APIs through CloudFront adds extra hops and overhead."*

**This is completely incorrect for cross-region or global traffic.** Routing `/api/*` through CloudFront provides three massive benefits:

### A. Edge TLS & TCP Handshake Termination
* **Direct to Origin**: A client in California connecting directly to Sydney must perform a TCP 3-way handshake (1 RTT) + TLS 1.3 handshake (1 RTT) across the Pacific before sending a single HTTP byte (~280 ms handshake delay).
* **Via CloudFront**: The client terminates TCP and TLS with the San Jose PoP in 10 ms. Between the San Jose PoP and the Sydney ALB, CloudFront maintains a **pre-warmed pool of persistent TCP Keep-Alive connections**. Your payment request immediately rides the pre-existing connection, saving hundreds of milliseconds.

### B. AWS Global Private Network Backbone vs. Public Internet
Traffic between CloudFront Edge PoPs and AWS regional origins travels across the **AWS Global Private Backbone**—dedicated, redundant trans-oceanic fiber optic links owned or leased by AWS. This completely bypasses congested public commercial ISP peering points, preventing packet drop spikes.

### C. Origin Masking & Free AWS Shield Standard
The Sydney ALB's security group can be locked down so that it only accepts traffic from CloudFront IP ranges (or verifies an encrypted `X-Origin-Verify` secret header). Attackers cannot probe or flood the ALB directly.

---

## 4. Networking Demystified: Route 53 vs. CloudFront Data Plane

Engineers often ask: *Does all traffic flow through Route 53 to CloudFront? Does Route 53 return a private IP?*

```text
[ Browser ] ──(1. DNS Query: UDP ~200B)──> [ Route 53 Anycast DNS ]
     │                                                │
     │ <──(2. Returns Public Anycast IP: 65.8.177.61)─┘
     │
     └──(3. Direct HTTPS Data Plane: 100% of Web Traffic)──> [ CloudFront SFO53 (65.8.177.61) ]
```

1. **Route 53 Never Touches Web Traffic**:
   Route 53 is an authoritative **DNS phonebook**, not a proxy. The client sends a single ~200-byte UDP query. Once Route 53 returns the IP, Route 53 is completely out of the picture.
2. **CloudFront Uses Public Anycast IPs**:
   Resolving a CloudFront domain from California:
   ```bash
   dig +short d111111abcdef8.cloudfront.net
   # 65.8.177.61
   ```
   Checking the IP location:
   ```json
   {
     "ip": "65.8.177.61",
     "hostname": "server-65-8-177-61.sfo53.r.cloudfront.net",
     "city": "San Jose",
     "region": "California",
     "org": "Amazon.com, Inc."
   }
   ```
   Clients in San Jose resolve to California IPs (`sfo53`); clients in London resolve to UK IPs (`lhr50`); clients in Tokyo resolve to Japan IPs (`nrt57`). Private IPs (`10.x.x.x`) are not routable on the public Internet.

---

## 5. How CloudFront Connects to AWS WAF v2: In-Process Memory Hooks vs. TCP/IP

Does CloudFront communicate with AWS WAF over TCP/IP sockets?

**No! There are zero network hops between CloudFront and AWS WAF.**

```mermaid
flowchart TD
    subgraph EDGE_SERVER["CloudFront Edge Server (e.g. SFO53 - California)"]
        PACKET["Incoming HTTPS Request"] --> PARSER["HTTP Request Parser (Memory)"]
        
        subgraph IN_PROCESS["CloudFront Reverse Proxy Daemon (C++ / Rust)"]
            PARSER --> WAF_HOOK["⚡ In-Process WAF Evaluation Hook<br/>(Sub-millisecond Regex & Token Bucket Match)"]
            
            WAF_HOOK --> DECISION{"WAF Match?"}
            DECISION -->|"SQLi / XSS / Bad Bot"| BLOCK["🚨 Drop & Return 403 Forbidden<br/>(Terminated in < 1ms at Edge)"]
            DECISION -->|"Clean Request"| CACHE["Proceed to Cache / Origin Pipeline"]
        end
    end
```

* **Control Plane Binding**: In Terraform, the connection is merely an ARN reference:
  ```hcl
  resource "aws_cloudfront_distribution" "this" {
    web_acl_id = aws_wafv2_web_acl.my_waf.arn
  }
  ```
* **Data Plane Execution**: AWS compiles the WAF rules (SQLi, Common Rule Set, Rate Limiting) and replicates them to the **memory of every CloudFront server globally**. When an HTTP request arrives, the proxy evaluates the WAF rules in the **same process and memory space**.
* **Zero Network Overhead**: Because it is an in-memory function call, inspection takes under **0.2 milliseconds**. Malicious requests are dropped on the spot, never reaching the origin.

---

## 6. Why Purely Domestic Systems (e.g. Germany) Still Must Use CloudFront

A natural question arises: *If a bank (like N26 or Trade Republic) only serves customers in Germany, and their backend is in Frankfurt (`eu-central-1`), do they still need CloudFront?*

**Yes. In production, 100% of enterprise systems still put CloudFront in front:**

1. **Global DDoS Absorption (AWS Shield Standard)**: Your legitimate customers may reside in Munich and Berlin, but attackers launching 100Gbps SYN floods can originate anywhere worldwide (Eastern Europe, North America). CloudFront absorbs and drops the attack at edge locations outside Germany, preventing the Frankfurt VPC from saturating.
2. **Municipal PoP Proximity**: AWS maintains edge locations in **Frankfurt, Berlin, Munich, and Düsseldorf**, interconnected with **DE-CIX** (the world's largest Internet exchange). A customer in Munich completes their TLS handshake in Munich (2 ms), avoiding national backbone hops.
3. **90% Origin Offloading**: 80% to 90% of banking app assets are static (JS bundles, SVG debit cards, fonts, CSS). Caching them at edge locations reduces load on backend Kubernetes clusters by 90%, and data transfer from S3 to CloudFront is **100% free ($0.00/GB)**.
4. **Compliance Mandates (PCI-DSS & SOC 2)**: PCI-DSS Requirement 6.6 strictly mandates a Web Application Firewall protecting public-facing endpoints. Combining CloudFront with WAF satisfies compliance audits out-of-the-box.

---

## 7. Production Checklist & Summary

| Architecture Requirement | Recommended Implementation |
| :--- | :--- |
| **Static Storage** | Private S3 Bucket with Origin Access Control (OAC) + SigV4. |
| **Edge Caching** | Cache-Control `public, max-age=86400` on immutable static media. |
| **Dynamic API Routing** | Path pattern `/api/*` with `CachingDisabled` and All-Viewer-Headers forwarding. |
| **Perimeter Defense** | AWS WAF v2 attached to CloudFront (`Scope = CLOUDFRONT`), enforcing Common Rules, SQLi, and Rate Limiting. |
| **DNS Resolution** | Route 53 `A (Alias)` record pointing to the CloudFront Distribution. |

By mastering the combination of **Route 53 Anycast DNS, CloudFront edge caching, AWS Global Private Backbone routing, and in-process AWS WAF**, you establish a resilient, sub-20ms global edge architecture capable of withstanding real-world internet storms.

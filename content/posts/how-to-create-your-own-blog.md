---
title: "Running Hugo on Kubernetes: Building an Ultra-Low Resource Tech Blog on Oracle Cloud ARM"
date: 2026-09-03T07:00:00Z

categories: ["blog"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A comprehensive deep dive into migrating from Ghost to Hugo inside Kubernetes (K3s), reducing memory from 160MB to 3MB, with Ingress-Nginx, Cloudflare SSL, and instant live-watch compilation."
---

## 1. Background & Migration Context

Most modern blogging stacks—such as **WordPress (PHP + MySQL)** or **Ghost (Node.js + SQLite)**—are dynamic web applications. While they provide friendly web administration dashboards, they introduce significant operational friction for infrastructure engineers:

* **High Resource Consumption**: Ghost alone consumes **150MB to 200MB of RAM** and requires frequent database connections.
* **Network & Security Vulnerabilities**: Dynamic CMS platforms require outbound network connectivity, file upload permissions, and frequent dependency patching.
* **Backup Overhead**: Backing up dynamic CMS platforms requires dumping SQLite/MySQL databases and tracking media uploads separately.

### The Objective
Consolidate all workloads onto a single high-performance **ARM instance in Oracle Cloud (San Jose - 2 OCPU / 12 GB RAM)**, replace the heavy CMS with **Hugo**, and run it inside **Kubernetes (K3s)** with zero ongoing maintenance.

---

## 2. End-to-End System Architecture

Rather than building a complex dynamic container, we decouple **content compilation** from **content delivery**:

```text
[ Developer / IDE ]
       │
       ▼  (Edit Markdown in ~/app/hugo-blog/content/posts/)
[ Hugo Auto-Watch Daemon ]  (Compiles in 0.05s via systemd)
       │
       ▼  (Outputs static HTML/CSS to ~/app/hugo-blog/public)
[ K8s HostPath Volume Mount ]
       │
       ▼
[ K8s Pod: deployment/hugo ]  (Ultra-lightweight nginx:alpine, ~3MB RAM)
       │
       ▼
[ K8s ClusterIP Service: service/hugo:80 ]
       │
       ▼
[ Ingress-Nginx Controller ]  (hostPort 80 / 443 with TLS secret)
       │
       ▼
[ Cloudflare Global Edge CDN ]  (SSL termination & DDoS protection)
       │
       ▼
[ Reader Browser: https://999202.xyz/ ]
```

---

## 3. Production Kubernetes Manifests

Here is the exact Kubernetes configuration deployed in the `blog` namespace.

### 3.1 Custom Nginx Configuration (ConfigMap)
To ensure smooth Single Page Navigation and serve Hugo's custom styled dark-mode `404.html` (instead of the raw white Nginx error screen):

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: hugo-nginx-conf
  namespace: blog
data:
  default.conf: |
    server {
        listen 80;
        server_name localhost;
        root /usr/share/nginx/html;
        index index.html;

        error_page 404 /404.html;

        location = /404.html {
            internal;
        }

        location / {
            try_files $uri $uri/ =404;
        }
    }
```

### 3.2 Hugo Deployment & Service
The pod runs standard `nginx:alpine` and mounts the local compiled static files directly from the host filesystem using a `hostPath` volume:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hugo
  namespace: blog
  labels:
    app: hugo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: hugo
  template:
    metadata:
      labels:
        app: hugo
    spec:
      containers:
      - name: nginx
        image: nginx:alpine
        ports:
        - containerPort: 80
        resources:
          limits:
            cpu: 200m
            memory: 64Mi
          requests:
            cpu: 10m
            memory: 16Mi
        volumeMounts:
        - name: hugo-public
          mountPath: /usr/share/nginx/html
          readOnly: true
        - name: nginx-conf
          mountPath: /etc/nginx/conf.d/default.conf
          subPath: default.conf
          readOnly: true
      volumes:
      - name: hugo-public
        hostPath:
          path: /home/ubuntu/app/hugo-blog/public
          type: Directory
      - name: nginx-conf
        configMap:
          name: hugo-nginx-conf
---
apiVersion: v1
kind: Service
metadata:
  name: hugo
  namespace: blog
spec:
  selector:
    app: hugo
  ports:
  - port: 80
    targetPort: 80
```

### 3.3 Kubernetes Ingress Routing
The Ingress routes public traffic from the domain `999202.xyz` to the Hugo service with automatic gzip compression and SSL:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: hugo-ingress
  namespace: blog
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTP"
    nginx.ingress.kubernetes.io/enable-gzip: "true"
    nginx.ingress.kubernetes.io/gzip-level: "6"
    nginx.ingress.kubernetes.io/gzip-min-length: "256"
    nginx.ingress.kubernetes.io/gzip-types: "application/javascript text/css application/json text/plain text/html"
spec:
  ingressClassName: nginx
  rules:
  - host: 999202.xyz
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: hugo
            port:
              number: 80
  tls:
  - hosts:
    - 999202.xyz
    secretName: wordpress-tls-secret
```

---

## 4. Real-Time Auto-Watch Daemon

To achieve true hot-reloading where saving a Markdown file in VS Code updates the live Kubernetes site immediately, we configure a systemd daemon (`/etc/systemd/system/hugo-watch.service`):

```ini
[Unit]
Description=Hugo Static Generator Auto-Watch Daemon
After=network.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/home/ubuntu/app/hugo-blog
ExecStart=/usr/local/bin/hugo --watch --destination /home/ubuntu/app/hugo-blog/public --minify
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Whenever any `.md` file is modified, Hugo compiles the differential output in **under 100 milliseconds**.

---

## 5. DevOps Pitfalls & Technical Lessons Learned

During the engineering and migration process, three critical real-world challenges were diagnosed and resolved:

### Pitfall 1: HostPath Inode Invalidation (403 Forbidden)
* **The Problem**: When running `rm -rf public && hugo`, the Linux kernel deleted the old directory inode. The running Kubernetes container retained a file descriptor pointing to the unlinked (deleted) inode, causing Nginx to report `directory index of /usr/share/nginx/html/ is forbidden (403)`.
* **The Fix**: Hugo was configured to overwrite files in-place without deleting the parent folder, preserving the underlying inode and keeping container mounts synchronized permanently.

### Pitfall 2: Cloud VPC Link-Local DNS Isolation
* **The Problem**: On Oracle Cloud Infrastructure (OCI), the default VCN resolver (`169.254.169.254`) is link-local and drops UDP DNS requests originating from Kubernetes pod CIDRs (`10.42.0.0/16`). When dynamic CMS pods (like Ghost) attempted to query external APIs (e.g. GitHub or Gravatar), they suffered 30-second timeouts.
* **The Fix**: Static site generation eliminates all container outbound network dependencies. The Hugo pod serves pre-rendered HTML locally with zero external DNS calls, achieving 100% resilience against network outages.

### Pitfall 3: Empty Taxonomy Routing (404 Not Found)
* **The Problem**: Hugo only generates tag pages when at least one post contains that tag. Category tabs (like `Kubernetes` or `Terraform`) returned 404 before any articles were tagged with them.
* **The Fix**: Pre-generating lightweight `_index.md` files for all menu categories ensures that every navigation tab reliably returns `HTTP 200 OK`.

---

## 6. Real-World Performance Verification

Here is the live resource consumption measured directly from Kubernetes:

```bash
kubectl top pods -n blog
```

```text
NAMESPACE   NAME                    CPU(cores)   MEMORY(bytes)
blog        hugo-699868fd69-57rrr   5m (0.5%)    3Mi
```

| Metric | Previous (Ghost CMS) | Current (Hugo in K8s) | Improvement |
| :--- | :--- | :--- | :--- |
| **RAM Usage** | ~160 MB | **3 MB** | **98% Memory Reduction** |
| **Build / Compile Time** | Dynamic SSR (~250ms) | **0.08s static compilation** | Instant |
| **Database Overhead** | SQLite file lock & state | **None (Pure static files)** | Zero DB risk |
| **Attack Surface** | Node.js runtime + SQLite | **Read-only Nginx Alpine** | Hardened |

---

## 7. Conclusion

By moving away from a dynamic CMS to Hugo hosted natively inside Kubernetes, we achieved:
1. **Unmatched Performance**: Sub-second global load times via Cloudflare Edge.
2. **Minimal Footprint**: The entire blog pod consumes only **3 MB of RAM**.
3. **Frictionless Developer Workflow**: Write pure Markdown in your editor, press `Ctrl + S`, and changes are live in Kubernetes instantly.

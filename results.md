# DNS Tunneling & Beaconing Detector — Report

**Total alerts:** 10

## Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 8 |

---

## Alert 1 — 10.2.96.204

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **Risk Score** | 40.2 / 100 |
| **DNS Score** | 0.0 |
| **Beacon Score** | 89.3 |
| **Flagged Domains** | — |

### Reasons

- Beaconing: Flow 10.2.96.204 → 185.220.101.47:443 scored 89/100 (60 events, mean IAT 59.9s, IAT CoV 0.026).
  - → Low IAT coefficient of variation (0.026 < 0.3) — highly periodic connections (mean interval 59.9s)
  - → Consistent payload size (size CoV 0.043 < 0.2) — fixed-size heartbeat pattern (mean 139 bytes)
  - → Short check-in interval (59.9s) with low jitter

### Top Beaconing Finding

- Flow: `10.2.96.204` → `185.220.101.47:443`
- Events: 60
- Mean IAT: 59.941s  (σ=1.540s, CoV=0.0257)
- Mean payload: 139 bytes  (σ=6, CoV=0.0430)

---

## Alert 2 — 10.1.140.122

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **Risk Score** | 39.4 / 100 |
| **DNS Score** | 71.6 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | evil-c2.net |

### Reasons

- DNS: Domain 'evil-c2.net' scored 72/100 on tunneling indicators (80 queries, 80 unique subdomains).
  - → Long subdomain labels (mean 32.3 chars > 20)
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → High unique subdomain count (80 > 50)
  - → Suspicious query type ratio (100% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `evil-c2.net`
- Queries: 80
- Unique subdomains: 80
- Mean entropy: 3.395 bits
- Max entropy: 4.864 bits
- Mean label length: 32.3 chars
- Suspicious query type ratio: 100.0%

---

## Alert 3 — 192.168.182.162

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 18.3 / 100 |
| **DNS Score** | 33.4 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | microsoft.com |

### Reasons

- DNS: Domain 'microsoft.com' scored 33/100 on tunneling indicators (41 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (37% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `microsoft.com`
- Queries: 41
- Unique subdomains: 1
- Mean entropy: 2.807 bits
- Max entropy: 2.807 bits
- Mean label length: 7.0 chars
- Suspicious query type ratio: 36.6%

---

## Alert 4 — 192.168.24.56

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 15.4 / 100 |
| **DNS Score** | 28.0 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | example.com |

### Reasons

- DNS: Domain 'example.com' scored 28/100 on tunneling indicators (30 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (37% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `example.com`
- Queries: 30
- Unique subdomains: 1
- Mean entropy: 2.252 bits
- Max entropy: 2.252 bits
- Mean label length: 6.0 chars
- Suspicious query type ratio: 36.7%

---

## Alert 5 — 192.168.100.68

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 14.7 / 100 |
| **DNS Score** | 26.6 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | digicert.com |

### Reasons

- DNS: Domain 'digicert.com' scored 27/100 on tunneling indicators (34 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (44% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `digicert.com`
- Queries: 34
- Unique subdomains: 1
- Mean entropy: 2.000 bits
- Max entropy: 2.000 bits
- Mean label length: 4.0 chars
- Suspicious query type ratio: 44.1%

---

## Alert 6 — 192.168.83.126

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 13.9 / 100 |
| **DNS Score** | 25.3 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | cloudflare.com |

### Reasons

- DNS: Domain 'cloudflare.com' scored 25/100 on tunneling indicators (45 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (42% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `cloudflare.com`
- Queries: 45
- Unique subdomains: 1
- Mean entropy: 1.585 bits
- Max entropy: 1.585 bits
- Mean label length: 3.0 chars
- Suspicious query type ratio: 42.2%

---

## Alert 7 — 192.168.235.213

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 13.4 / 100 |
| **DNS Score** | 24.4 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | github.com |

### Reasons

- DNS: Domain 'github.com' scored 24/100 on tunneling indicators (28 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (39% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `github.com`
- Queries: 28
- Unique subdomains: 1
- Mean entropy: 1.585 bits
- Max entropy: 1.585 bits
- Mean label length: 3.0 chars
- Suspicious query type ratio: 39.3%

---

## Alert 8 — 192.168.73.121

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 13.4 / 100 |
| **DNS Score** | 24.3 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | googleapis.com |

### Reasons

- DNS: Domain 'googleapis.com' scored 24/100 on tunneling indicators (56 queries, 2 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)
  - → Suspicious query type ratio (34% TXT/NULL/MX/ANY)

### Top DNS Finding

- Domain: `googleapis.com`
- Queries: 56
- Unique subdomains: 2
- Mean entropy: 1.882 bits
- Max entropy: 2.322 bits
- Mean label length: 4.5 chars
- Suspicious query type ratio: 33.9%

---

## Alert 9 — 192.168.101.152

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 11.7 / 100 |
| **DNS Score** | 21.2 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | google.com |

### Reasons

- DNS: Domain 'google.com' scored 21/100 on tunneling indicators (28 queries, 1 unique subdomains).
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)

### Top DNS Finding

- Domain: `google.com`
- Queries: 28
- Unique subdomains: 1
- Mean entropy: 0.000 bits
- Max entropy: -0.000 bits
- Mean label length: 3.0 chars
- Suspicious query type ratio: 28.6%

---

## Alert 10 — 192.168.202.113

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Risk Score** | 10.0 / 100 |
| **DNS Score** | 18.2 |
| **Beacon Score** | 0.0 |
| **Flagged Domains** | amazonaws.com |

### Reasons

- DNS: Domain 'amazonaws.com' scored 18/100 on tunneling indicators (38 queries, 1 unique subdomains).
  - → High digit ratio in labels (0.50 > 0.3)
  - → Base32-like character ratio (1.00 > 0.6)
  - → Base64-like character ratio (1.00 > 0.7)

### Top DNS Finding

- Domain: `amazonaws.com`
- Queries: 38
- Unique subdomains: 1
- Mean entropy: 1.000 bits
- Max entropy: 1.000 bits
- Mean label length: 2.0 chars
- Suspicious query type ratio: 21.1%

---

# DNS Tunneling & Beaconing Detector

A modular Python prototype that analyses DNS query logs and outbound connection
intervals to detect covert Command-and-Control (C2) channels, DNS tunneling, and
periodic malware beaconing.

---

## Problem Statement

Attackers use two stealthy techniques to maintain persistent access:

1. **DNS Tunneling** – data is exfiltrated or C2 traffic is hidden inside DNS
   queries/responses. Payloads are encoded in subdomains (Base32/Base64),
   making queries unusually long, high-entropy, and voluminous.

2. **Beaconing** – implants phone home at regular intervals (with slight jitter
   to evade naive rate-based rules). The periodic inter-arrival time (IAT) and
   consistent packet sizes are distinguishable from normal bursty traffic.

---

## Detection Methodology

### 1. DNS Tunneling (Shannon Entropy + Heuristics)

For each queried fully-qualified domain name (FQDN), the tool extracts the
leftmost subdomain labels and computes:

#### Shannon Entropy
```
H(x) = -∑ p(c) · log₂(p(c))   for each unique character c in the label
```
Normal hostnames have entropy ≈ 2–3 bits. Base32/Base64-encoded payloads
typically exceed **3.5 bits**.

#### Additional per-domain metrics
| Metric | Tunnel indicator |
|---|---|
| Mean subdomain label length | > 20 characters |
| Digit ratio in labels | > 0.3 |
| Base32-like char ratio | > 0.6 (chars in `A-Z2-7`) |
| Base64-like char ratio | > 0.7 (chars in `A-Za-z0-9+/=`) |
| Unique subdomain count | > 50 unique labels per domain in the window |
| Suspicious query types | TXT, NULL, MX, CNAME anomalies |

### 2. Beaconing (IAT Periodicity Scoring)

For each source-IP → destination-IP:port pair the tool collects timestamps and
computes:

#### Coefficient of Variation (CoV) of Inter-Arrival Times
```
CoV = σ(IAT) / μ(IAT)
```
Legitimate bursty traffic has CoV > 1. Periodic beaconing shows CoV < 0.3.

#### Payload Size Consistency
```
size_cv = σ(payload_bytes) / μ(payload_bytes)
```
C2 callbacks often carry fixed-size heartbeats (size_cv < 0.2).

### 3. Correlation & Risk Score

Both signal sets feed into a weighted risk score (0–100):

```
risk = min(100,
    dns_entropy_score   * 25 +
    dns_volume_score    * 20 +
    dns_type_score      * 15 +
    beacon_cov_score    * 25 +
    beacon_size_score   * 15
)
```

Severity tiers:

| Score | Severity |
|---|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

---

## Setup

```bash
git clone <repo>
cd dns_beaconing_detector
pip install -r requirements.txt

# Optional – for PCAP support
pip install scapy
# or
pip install dpkt

# Optional – for improved periodicity analysis
pip install numpy scipy
```

---

## CLI Usage

```bash
# Generate synthetic sample data (benign + tunneling + beaconing)
python -m src.cli --generate-samples --output-json samples.json

# Analyse a CSV log file
python -m src.cli --input traffic.csv --output-json results.json --output-md results.md

# Analyse a PCAP file (requires scapy or dpkt)
python -m src.cli --input capture.pcap --output-json results.json
```

### Input CSV columns (minimum required)
```
timestamp, src_ip, dst_ip, dst_port, query_name, query_type, payload_bytes
```

### Input JSONL columns (one JSON object per line)
```json
{"timestamp": 1700000000.0, "src_ip": "10.0.0.1", "dst_ip": "8.8.8.8",
 "dst_port": 53, "query_name": "evil.tunnel.example.com", "query_type": "TXT",
 "payload_bytes": 512}
```

---

## Project Structure

```
dns_beaconing_detector/
├── README.md
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── parsers.py          # Log/PCAP readers + synthetic data generator
│   ├── dns_analyzer.py     # Entropy, heuristics, query-type anomalies
│   ├── beaconing_analyzer.py  # IAT, CoV, payload size consistency
│   ├── correlator.py       # Risk score, severity, plain-English reasons
│   └── cli.py              # argparse entry point
└── tests/
    ├── __init__.py
    └── test_detector.py    # pytest suite
```

---

## Limitations & False-Positive Considerations

| Source | Why it may trigger | Mitigation |
|---|---|---|
| CDN edge nodes | High unique-subdomain counts (e.g. `<hash>.cdn.example.com`) | Allowlist known CDN domains |
| Automatic update services | Regular polling intervals resemble beaconing | Allowlist known update endpoints |
| NTP / heartbeat services | Very low IAT CoV | Allowlist by port (123) or IP |
| Short-label base32 FQDNs | DKIM/SPF records occasionally encoded | Filter on query type context |
| Low-traffic pairs | CoV is unreliable with < 5 samples | Minimum sample threshold enforced |

The detector is a **triage aid**, not a ground-truth oracle. All alerts should
be reviewed by an analyst before actioning.

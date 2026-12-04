"""
dns_analyzer.py — DNS tunneling detection via entropy and heuristics.

Security fixes applied
----------------------
  D-01  tldextract used for correct eTLD+1 (falls back to naive split if not installed).
  D-02  NaN/inf guard after score computation.
  D-03  Base64 signal removed (near-universal false positive).
  D-04  CNAME removed from SUSPICIOUS_QTYPES.
  D-05  Returns one DNSFinding per (src_ip, domain) pair — not just top querier.
  D-06  Removed unused `import re`.
"""

from __future__ import annotations

import math
import string
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .parsers import TrafficRecord

# ---------------------------------------------------------------------------
# Optional tldextract for correct eTLD+1  (D-01)
# ---------------------------------------------------------------------------
try:
    import tldextract as _tldextract  # type: ignore
    def _registered_domain(fqdn: str) -> Tuple[str, str]:
        """Return (registered_domain, subdomain) using the Public Suffix List."""
        fqdn = fqdn.rstrip(".").lower()
        ext  = _tldextract.extract(fqdn)
        reg  = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
        sub  = ext.subdomain
        return reg, sub
except ImportError:
    # Fallback: naive last-2-labels split (inaccurate for .co.uk etc.)
    def _registered_domain(fqdn: str) -> Tuple[str, str]:  # type: ignore[misc]
        """Rough eTLD+1 (no PSL). Install tldextract for accuracy."""
        fqdn  = fqdn.rstrip(".").lower()
        parts = fqdn.split(".")
        if len(parts) <= 2:
            return fqdn, ""
        return ".".join(parts[-2:]), ".".join(parts[:-2])


# ---------------------------------------------------------------------------
# Thresholds (tunable)
# ---------------------------------------------------------------------------

ENTROPY_THRESHOLD       = 3.5    # bits; above → suspicious
LABEL_LENGTH_THRESHOLD  = 20     # characters
DIGIT_RATIO_THRESHOLD   = 0.30
BASE32_RATIO_THRESHOLD  = 0.60
UNIQUE_SUB_THRESHOLD    = 50     # unique labels per domain per src_ip

# D-04: CNAME removed — it is normal traffic (CDNs, service discovery)
SUSPICIOUS_QTYPES = {"TXT", "NULL", "MX", "ANY"}


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class DNSFinding:
    domain:                 str    # registered domain (eTLD+1)
    src_ip:                 str    # querying host
    query_count:            int
    unique_subdomain_count: int
    mean_entropy:           float
    max_entropy:            float
    mean_label_length:      float
    digit_ratio:            float
    base32_ratio:           float
    suspicious_qtype_ratio: float
    indicators: List[str]   = field(default_factory=list)
    dns_score:  float       = 0.0  # 0–100 contribution score


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_BASE32_CHARS = set("abcdefghijklmnopqrstuvwxyz234567")


def shannon_entropy(s: str) -> float:
    """Return Shannon entropy (bits) of string s."""
    if not s:
        return 0.0
    counts = Counter(s)
    total  = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _label_metrics(label: str) -> Dict[str, float]:
    """Compute character-class ratios for a single subdomain label."""
    if not label:
        return {"entropy": 0.0, "length": 0.0, "digit_ratio": 0.0, "base32_ratio": 0.0}
    low    = label.lower()
    n      = len(low)
    digits = sum(1 for c in low if c.isdigit())
    b32    = sum(1 for c in low if c in _BASE32_CHARS)
    return {
        "entropy":      shannon_entropy(low),
        "length":       float(n),
        "digit_ratio":  digits / n,
        "base32_ratio": b32 / n,
    }


def _mean(lst: List[float]) -> float:
    return sum(lst) / len(lst) if lst else 0.0


# ---------------------------------------------------------------------------
# Main analyser  (D-05: one finding per src_ip × domain)
# ---------------------------------------------------------------------------

def analyze_dns(records: List[TrafficRecord]) -> List[DNSFinding]:
    """Analyse records for DNS tunneling.

    Returns one DNSFinding per (src_ip, registered_domain) pair so that
    every querying host is independently assessed (D-05).
    """
    # Group by (src_ip, registered_domain)
    pair_records: Dict[Tuple[str, str], List[TrafficRecord]] = defaultdict(list)
    for rec in records:
        if not rec.query_name:
            continue
        reg, _ = _registered_domain(rec.query_name)
        if not reg:
            continue
        pair_records[(rec.src_ip, reg)].append(rec)

    findings: List[DNSFinding] = []

    for (src_ip, domain), recs in pair_records.items():
        unique_subs:  set         = set()
        all_entropies: List[float] = []
        all_lengths:   List[float] = []
        all_digit_r:   List[float] = []
        all_b32_r:     List[float] = []
        suspicious_qt = 0

        for rec in recs:
            _, subdomain = _registered_domain(rec.query_name)
            if subdomain:
                unique_subs.add(subdomain)
                for label in subdomain.split("."):
                    if label:
                        m = _label_metrics(label)
                        all_entropies.append(m["entropy"])
                        all_lengths.append(m["length"])
                        all_digit_r.append(m["digit_ratio"])
                        all_b32_r.append(m["base32_ratio"])
            if rec.query_type in SUSPICIOUS_QTYPES:
                suspicious_qt += 1

        mean_ent   = _mean(all_entropies)
        max_ent    = max(all_entropies) if all_entropies else 0.0
        mean_len   = _mean(all_lengths)
        digit_r    = _mean(all_digit_r)
        b32_r      = _mean(all_b32_r)
        qt_ratio   = suspicious_qt / len(recs)
        unique_cnt = len(unique_subs)

        # --- Indicators ---
        indicators: List[str] = []
        if mean_ent > ENTROPY_THRESHOLD:
            indicators.append(
                f"High mean subdomain entropy ({mean_ent:.2f} bits > {ENTROPY_THRESHOLD})"
            )
        if mean_len > LABEL_LENGTH_THRESHOLD:
            indicators.append(
                f"Long subdomain labels (mean {mean_len:.1f} chars > {LABEL_LENGTH_THRESHOLD})"
            )
        if digit_r > DIGIT_RATIO_THRESHOLD:
            indicators.append(
                f"High digit ratio in labels ({digit_r:.2f} > {DIGIT_RATIO_THRESHOLD})"
            )
        if b32_r > BASE32_RATIO_THRESHOLD:
            indicators.append(
                f"Base32-like character ratio ({b32_r:.2f} > {BASE32_RATIO_THRESHOLD})"
            )
        if unique_cnt > UNIQUE_SUB_THRESHOLD:
            indicators.append(
                f"High unique subdomain count ({unique_cnt} > {UNIQUE_SUB_THRESHOLD})"
            )
        if qt_ratio > 0.3:
            indicators.append(
                f"Suspicious query type ratio ({qt_ratio:.0%} TXT/NULL/MX/ANY)"
            )

        # --- Score (0–100) ---
        score = 0.0
        score += min(25.0, max(0.0, (mean_ent - 2.0) / (5.0 - 2.0) * 25.0))
        score += min(20.0, (unique_cnt / UNIQUE_SUB_THRESHOLD) * 20.0)
        score += min(15.0, qt_ratio * 15.0 / 0.5)
        score += min(15.0, (mean_len / LABEL_LENGTH_THRESHOLD) * 15.0)
        score += min(10.0, b32_r * 10.0)
        score  = min(100.0, score)

        # D-02: guard against NaN / inf propagation
        if not math.isfinite(score):
            score = 0.0

        findings.append(DNSFinding(
            domain=domain,
            src_ip=src_ip,
            query_count=len(recs),
            unique_subdomain_count=unique_cnt,
            mean_entropy=round(mean_ent, 3),
            max_entropy=round(max_ent, 3),
            mean_label_length=round(mean_len, 2),
            digit_ratio=round(digit_r, 3),
            base32_ratio=round(b32_r, 3),
            suspicious_qtype_ratio=round(qt_ratio, 3),
            indicators=indicators,
            dns_score=round(score, 2),
        ))

    findings.sort(key=lambda f: f.dns_score, reverse=True)
    return findings

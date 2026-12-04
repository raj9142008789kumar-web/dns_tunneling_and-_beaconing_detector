"""
correlator.py — Combines DNS and beaconing findings into a unified alert.

Security fixes applied
----------------------
  C-01  Sum-based DNS score aggregation (weighted, capped at 100) replaces
        naive max — catches distributed tunnel campaigns spread across domains.
  C-02  Domain names and IP strings are sanitised (newlines stripped) before
        embedding in reason strings to prevent log injection.
  C-03  Zero-risk alerts are suppressed (risk == 0.0 → skipped).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from .dns_analyzer       import DNSFinding
from .beaconing_analyzer import BeaconingFinding


# ---------------------------------------------------------------------------
# Weights
# ---------------------------------------------------------------------------

DNS_WEIGHT    = 0.55
BEACON_WEIGHT = 0.45


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _severity(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")  # C-02: strip control characters


def _safe_str(value: str) -> str:
    """C-02: Remove control characters (newlines, tabs, escapes) from
    user-data strings before embedding in log/reason output."""
    return _CTRL_RE.sub(" ", value).strip()


def _aggregate_dns_score(findings: List[DNSFinding]) -> float:
    """C-01: Weighted sum aggregation rather than max.

    Uses a diminishing-returns formula so that many low-scoring domains
    accumulate correctly without trivially reaching 100.

    Formula:  min(100, 0.6 * max_score + 0.4 * mean_score * scaling)
    """
    if not findings:
        return 0.0
    scores = [f.dns_score for f in findings if f.dns_score > 0]
    if not scores:
        return 0.0
    max_s  = max(scores)
    mean_s = sum(scores) / len(scores)
    # Scale up when many domains are involved (distributed campaign signal)
    volume_factor = min(2.0, 1.0 + (len(scores) - 1) * 0.1)
    combined = 0.6 * max_s + 0.4 * mean_s * volume_factor
    return min(100.0, combined)


# ---------------------------------------------------------------------------
# Data structure
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    src_ip:       str
    risk_score:   float          # 0–100
    severity:     str            # Low / Medium / High / Critical
    dns_score:    float
    beacon_score: float
    domains:      List[str]
    reasons:      List[str]      # human-readable explanations
    dns_findings:    List[DNSFinding]      = field(default_factory=list)
    beacon_findings: List[BeaconingFinding] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

def correlate(
    dns_findings:    List[DNSFinding],
    beacon_findings: List[BeaconingFinding],
) -> List[Alert]:
    """Merge DNS and beaconing findings by source IP into Alerts.

    C-01: uses sum-based DNS score aggregation.
    C-03: zero-risk alerts are suppressed.
    Sorted by descending risk_score.
    """
    dns_by_src: Dict[str, List[DNSFinding]] = {}
    for f in dns_findings:
        dns_by_src.setdefault(f.src_ip, []).append(f)

    beacon_by_src: Dict[str, List[BeaconingFinding]] = {}
    for f in beacon_findings:
        beacon_by_src.setdefault(f.src_ip, []).append(f)

    all_srcs = set(dns_by_src) | set(beacon_by_src)
    alerts:   List[Alert] = []

    for src in all_srcs:
        d_findings = dns_by_src.get(src, [])
        b_findings = beacon_by_src.get(src, [])

        # C-01: sum-based aggregation for DNS
        agg_dns_score   = _aggregate_dns_score(d_findings)
        max_beacon_score = max((f.beacon_score for f in b_findings), default=0.0)

        risk = round(
            agg_dns_score * DNS_WEIGHT + max_beacon_score * BEACON_WEIGHT,
            2,
        )
        risk = min(100.0, risk)

        # C-03: suppress zero-risk entries
        if risk == 0.0:
            continue

        severity = _severity(risk)
        domains  = [f.domain for f in d_findings if f.dns_score > 0]

        # C-02: sanitise user-data before embedding in reason strings
        safe_src = _safe_str(src)
        reasons: List[str] = []

        if d_findings:
            top_dns = max(d_findings, key=lambda f: f.dns_score)
            if top_dns.dns_score > 0:
                safe_domain = _safe_str(top_dns.domain)
                reasons.append(
                    f"DNS: Domain '{safe_domain}' scored "
                    f"{top_dns.dns_score:.0f}/100 on tunneling indicators "
                    f"({top_dns.query_count} queries, "
                    f"{top_dns.unique_subdomain_count} unique subdomains)."
                )
                for ind in top_dns.indicators:
                    reasons.append(f"  \u2192 {_safe_str(ind)}")

        if b_findings:
            top_b = max(b_findings, key=lambda f: f.beacon_score)
            if top_b.beacon_score > 0:
                safe_dst = _safe_str(top_b.dst_ip)
                reasons.append(
                    f"Beaconing: Flow {safe_src} \u2192 {safe_dst}:{top_b.dst_port} "
                    f"scored {top_b.beacon_score:.0f}/100 "
                    f"({top_b.event_count} events, mean IAT {top_b.mean_iat:.1f}s, "
                    f"IAT CoV {top_b.iat_cov:.3f})."
                )
                for ind in top_b.indicators:
                    reasons.append(f"  \u2192 {_safe_str(ind)}")

        if not reasons:
            reasons.append("No significant indicators detected.")

        alerts.append(Alert(
            src_ip=src,
            risk_score=risk,
            severity=severity,
            dns_score=agg_dns_score,
            beacon_score=max_beacon_score,
            domains=domains,
            reasons=reasons,
            dns_findings=d_findings,
            beacon_findings=b_findings,
        ))

    alerts.sort(key=lambda a: a.risk_score, reverse=True)
    return alerts

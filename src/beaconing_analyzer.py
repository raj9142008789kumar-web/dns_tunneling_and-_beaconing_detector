"""
beaconing_analyzer.py — Outbound connection beaconing detector.

Security fixes applied
----------------------
  B-03  Per-flow record cap (MAX_FLOW_RECORDS from parsers).
  B-04  interval_pts bonus made independent: fires only when IAT score
        is NOT already maxed, preventing mechanical double-counting.
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .parsers import TrafficRecord, MAX_FLOW_RECORDS


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

IAT_COV_THRESHOLD  = 0.30   # below → suspicious periodicity
SIZE_COV_THRESHOLD = 0.20   # below → suspicious size consistency
MIN_EVENTS         = 5      # minimum events per flow to analyse


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class BeaconingFinding:
    src_ip:      str
    dst_ip:      str
    dst_port:    int
    event_count: int
    mean_iat:    float    # seconds
    stddev_iat:  float
    iat_cov:     float    # coefficient of variation; low = periodic
    mean_size:   float    # bytes
    stddev_size: float
    size_cov:    float
    indicators:   List[str] = field(default_factory=list)
    beacon_score: float     = 0.0   # 0–100


FlowKey = Tuple[str, str, int]   # (src_ip, dst_ip, dst_port)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_cov(values: List[float]) -> float:
    """Return CoV (σ/μ), or 999.0 when mean is zero."""
    if len(values) < 2:
        return 999.0
    mu = statistics.mean(values)
    if mu == 0:
        return 999.0
    return statistics.pstdev(values) / mu


def _iat_list(timestamps: List[float]) -> List[float]:
    """Inter-arrival times from a sorted timestamp list."""
    ts = sorted(timestamps)
    return [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]


# ---------------------------------------------------------------------------
# Main analyser
# ---------------------------------------------------------------------------

def analyze_beaconing(records: List[TrafficRecord]) -> List[BeaconingFinding]:
    """Analyse records for beaconing patterns.

    Groups by (src_ip, dst_ip, dst_port) flow.
    B-03: each flow accumulates at most MAX_FLOW_RECORDS events.
    Returns one BeaconingFinding per suspicious flow, sorted by beacon_score.
    """
    flows: Dict[FlowKey, List[TrafficRecord]] = defaultdict(list)
    for rec in records:
        key: FlowKey = (rec.src_ip, rec.dst_ip, rec.dst_port)
        # B-03: cap per-flow record count to prevent OOM on single-flow floods
        if len(flows[key]) < MAX_FLOW_RECORDS:
            flows[key].append(rec)

    findings: List[BeaconingFinding] = []

    for (src, dst, port), recs in flows.items():
        if len(recs) < MIN_EVENTS:
            continue

        timestamps = [r.timestamp for r in recs]
        sizes      = [float(r.payload_bytes) for r in recs]

        iats = _iat_list(timestamps)
        if not iats:
            continue

        mean_iat   = statistics.mean(iats)
        std_iat    = statistics.pstdev(iats)
        iat_cov    = _safe_cov(iats)
        mean_size  = statistics.mean(sizes)
        std_size   = statistics.pstdev(sizes)
        size_cov   = _safe_cov(sizes)

        # --- Indicators ---
        indicators: List[str] = []
        if iat_cov < IAT_COV_THRESHOLD:
            indicators.append(
                f"Low IAT coefficient of variation ({iat_cov:.3f} < {IAT_COV_THRESHOLD}) "
                f"— highly periodic connections (mean interval {mean_iat:.1f}s)"
            )
        if size_cov < SIZE_COV_THRESHOLD:
            indicators.append(
                f"Consistent payload size (size CoV {size_cov:.3f} < {SIZE_COV_THRESHOLD}) "
                f"— fixed-size heartbeat pattern (mean {mean_size:.0f} bytes)"
            )
        if mean_iat < 120 and iat_cov < 0.5:
            indicators.append(
                f"Short check-in interval ({mean_iat:.1f}s) with low jitter"
            )

        # --- Score (0–100) ---
        # IAT component: 0.0 CoV → 50 pts, 0.3 CoV → 0 pts
        iat_pts = max(
            0.0,
            (IAT_COV_THRESHOLD - min(iat_cov, IAT_COV_THRESHOLD))
            / IAT_COV_THRESHOLD * 50.0,
        )
        # Size component: 0.0 CoV → 30 pts, 0.2 CoV → 0 pts
        size_pts = max(
            0.0,
            (SIZE_COV_THRESHOLD - min(size_cov, SIZE_COV_THRESHOLD))
            / SIZE_COV_THRESHOLD * 30.0,
        )
        # B-04: interval bonus only when IAT is NOT already fully saturated
        # (iat_pts < 50 means CoV > 0, so the bonus adds genuinely new info)
        # Condition: short interval (<120s) AND low size CoV (independent signal)
        interval_pts = 20.0 if (mean_iat < 120 and size_cov < SIZE_COV_THRESHOLD
                                 and iat_pts < 50.0) else 0.0

        beacon_score = min(100.0, iat_pts + size_pts + interval_pts)

        findings.append(BeaconingFinding(
            src_ip=src,
            dst_ip=dst,
            dst_port=port,
            event_count=len(recs),
            mean_iat=round(mean_iat, 3),
            stddev_iat=round(std_iat, 3),
            iat_cov=round(iat_cov, 4),
            mean_size=round(mean_size, 2),
            stddev_size=round(std_size, 2),
            size_cov=round(size_cov, 4),
            indicators=indicators,
            beacon_score=round(beacon_score, 2),
        ))

    findings = [f for f in findings if f.beacon_score > 0]
    findings.sort(key=lambda f: f.beacon_score, reverse=True)
    return findings

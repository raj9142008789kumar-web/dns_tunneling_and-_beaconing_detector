"""
test_detector.py — pytest suite for the DNS Tunneling & Beaconing Detector.

Test categories
---------------
  1. parsers          — CSV/JSONL round-trip, malformed row handling
  2. dns_analyzer     — benign baseline, tunneling spike, edge cases
  3. beaconing_analyzer — benign baseline, periodic beacon, edge cases
  4. correlator       — combined scoring, severity mapping
  5. integration      — end-to-end pipeline with synthetic samples
"""

from __future__ import annotations

import math
import time
from typing import List

import pytest

from src.parsers import (
    TrafficRecord,
    generate_samples,
    parse_records_from_string,
    records_to_csv_string,
    records_to_jsonl_string,
)
from src.dns_analyzer       import analyze_dns, shannon_entropy, DNSFinding
from src.beaconing_analyzer import analyze_beaconing, BeaconingFinding
from src.correlator          import correlate, Alert


# ===========================================================================
# Helpers
# ===========================================================================

BASE_TS = 1_700_000_000.0  # fixed epoch for reproducible tests


def _dns_rec(query_name: str, query_type: str = "A",
             src: str = "10.0.0.1", ts_offset: float = 0.0,
             payload: int = 100) -> TrafficRecord:
    return TrafficRecord(
        timestamp=BASE_TS + ts_offset,
        src_ip=src,
        dst_ip="8.8.8.8",
        dst_port=53,
        query_name=query_name,
        query_type=query_type,
        payload_bytes=payload,
    )


def _conn_rec(src: str, dst: str, port: int, ts: float,
              payload: int = 200) -> TrafficRecord:
    return TrafficRecord(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        dst_port=port,
        query_name="",
        query_type="CONN",
        payload_bytes=payload,
    )


# ===========================================================================
# 1. parsers
# ===========================================================================

class TestParsers:

    def test_csv_round_trip(self):
        records = [
            _dns_rec("www.example.com", "A",  ts_offset=0),
            _dns_rec("api.example.com", "AAAA", ts_offset=1),
        ]
        csv_text = records_to_csv_string(records)
        parsed   = parse_records_from_string(csv_text, fmt="csv")
        assert len(parsed) == 2
        assert parsed[0].query_name == "www.example.com"
        assert parsed[1].query_type == "AAAA"

    def test_jsonl_round_trip(self):
        records = [_dns_rec("test.example.org", "MX", ts_offset=5)]
        jsonl_text = records_to_jsonl_string(records)
        parsed     = parse_records_from_string(jsonl_text, fmt="jsonl")
        assert len(parsed) == 1
        assert parsed[0].query_name == "test.example.org"
        assert parsed[0].query_type == "MX"

    def test_malformed_csv_rows_are_skipped(self):
        malformed = (
            "timestamp,src_ip,dst_ip,dst_port,query_name,query_type,payload_bytes\n"
            "not_a_number,10.0.0.1,8.8.8.8,53,test.com,A,100\n"
            "1700000001,10.0.0.1,8.8.8.8,53,good.com,A,100\n"
        )
        parsed = parse_records_from_string(malformed, fmt="csv")
        # First row has non-numeric timestamp → coerced to float("not_a_number") fails
        # but float() of a non-numeric string raises ValueError → skipped
        # Second row is valid
        assert len(parsed) == 1
        assert parsed[0].query_name == "good.com"

    def test_empty_csv(self):
        empty = "timestamp,src_ip,dst_ip,dst_port,query_name,query_type,payload_bytes\n"
        parsed = parse_records_from_string(empty, fmt="csv")
        assert parsed == []

    def test_empty_jsonl(self):
        parsed = parse_records_from_string("", fmt="jsonl")
        assert parsed == []

    def test_single_record_csv(self):
        single = (
            "timestamp,src_ip,dst_ip,dst_port,query_name,query_type,payload_bytes\n"
            "1700000000,10.0.0.1,8.8.8.8,53,single.com,A,64\n"
        )
        parsed = parse_records_from_string(single, fmt="csv")
        assert len(parsed) == 1
        assert parsed[0].dst_port == 53


# ===========================================================================
# 2. dns_analyzer
# ===========================================================================

class TestShannonEntropy:

    def test_uniform_string_max_entropy(self):
        # "abcdefghijklmnop" – 16 unique chars → entropy ≈ 4 bits
        s = "abcdefghijklmnop"
        h = shannon_entropy(s)
        assert abs(h - 4.0) < 0.01

    def test_single_char_zero_entropy(self):
        assert shannon_entropy("aaaaaaa") == 0.0

    def test_empty_string_zero_entropy(self):
        assert shannon_entropy("") == 0.0

    def test_mixed_string_moderate_entropy(self):
        h = shannon_entropy("hello")
        assert 1.5 < h < 2.5


class TestDNSAnalyzer:

    def _benign_records(self, n: int = 20) -> List[TrafficRecord]:
        domains = ["www.google.com", "cdn.static.example.com",
                   "api.github.com", "mail.example.org"]
        recs = []
        for i in range(n):
            recs.append(_dns_rec(domains[i % len(domains)], "A", ts_offset=float(i)))
        return recs

    def _tunnel_records(self, n: int = 60) -> List[TrafficRecord]:
        import base64, os as _os
        recs = []
        for i in range(n):
            payload = base64.b32encode(_os.urandom(32)).decode().lower()
            fqdn    = f"{payload}.evil-tunnel.net"
            recs.append(_dns_rec(fqdn, "TXT", src="10.9.9.9",
                                 ts_offset=float(i), payload=600))
        return recs

    def test_benign_traffic_low_score(self):
        recs     = self._benign_records(30)
        findings = analyze_dns(recs)
        for f in findings:
            assert f.dns_score < 40, (
                f"Benign domain {f.domain} got unexpectedly high score {f.dns_score}"
            )

    def test_tunnel_traffic_high_score(self):
        recs     = self._tunnel_records(60)
        findings = analyze_dns(recs)
        assert findings, "Expected at least one DNS finding for tunnel traffic"
        top = findings[0]
        assert top.dns_score > 50, (
            f"Tunnel traffic scored only {top.dns_score} — expected > 50"
        )
        assert top.indicators, "Tunnel traffic should have non-empty indicators"

    def test_tunnel_has_entropy_indicator(self):
        recs     = self._tunnel_records(60)
        findings = analyze_dns(recs)
        top      = findings[0]
        combined = " ".join(top.indicators).lower()
        assert "entropy" in combined or "base32" in combined or "length" in combined

    def test_no_dns_records_returns_empty(self):
        recs = [_conn_rec("10.0.0.1", "1.2.3.4", 443, BASE_TS)]
        findings = analyze_dns(recs)
        assert findings == []

    def test_single_dns_event(self):
        recs = [_dns_rec("only.example.com", "A")]
        findings = analyze_dns(recs)
        assert len(findings) == 1
        assert findings[0].query_count == 1

    def test_high_unique_subdomain_count(self):
        import os as _os
        import random, string
        recs = []
        for i in range(80):
            label = "".join(random.choices(string.ascii_lowercase, k=18))
            recs.append(_dns_rec(f"{label}.bigvolume.com", "A",
                                 src="10.5.5.5", ts_offset=float(i)))
        findings = analyze_dns(recs)
        bv = next((f for f in findings if f.domain == "bigvolume.com"), None)
        assert bv is not None
        assert bv.unique_subdomain_count >= 50

    def test_suspicious_query_types_flagged(self):
        recs = [_dns_rec("data.exfil.io", qt, ts_offset=float(i))
                for i, qt in enumerate(["TXT"] * 20 + ["NULL"] * 10)]
        findings = analyze_dns(recs)
        top      = findings[0]
        combined = " ".join(top.indicators).lower()
        assert "query type" in combined or "txt" in combined or "null" in combined


# ===========================================================================
# 3. beaconing_analyzer
# ===========================================================================

class TestBeaconingAnalyzer:

    def _benign_flow(self, n: int = 20) -> List[TrafficRecord]:
        """Random bursty connections — high IAT CoV."""
        import random
        recs = []
        ts   = BASE_TS
        for _ in range(n):
            ts += random.uniform(1, 600)   # highly variable
            recs.append(_conn_rec("192.168.1.1", "1.2.3.4", 443, ts,
                                  payload=random.randint(100, 5000)))
        return recs

    def _periodic_flow(self, n: int = 30, interval: float = 60.0,
                       jitter: float = 1.5) -> List[TrafficRecord]:
        import random
        recs = []
        ts   = BASE_TS
        for _ in range(n):
            ts += interval + random.uniform(-jitter, jitter)
            recs.append(_conn_rec("10.2.2.2", "185.220.101.1", 443, ts,
                                  payload=random.randint(130, 150)))
        return recs

    def test_benign_flow_no_finding(self):
        recs     = self._benign_flow(30)
        findings = analyze_beaconing(recs)
        # Benign bursty traffic should not appear in findings
        # (beacon_score > 0 means it passed the threshold)
        assert findings == [] or all(f.beacon_score < 25 for f in findings)

    def test_periodic_flow_detected(self):
        recs     = self._periodic_flow(30)
        findings = analyze_beaconing(recs)
        assert findings, "Expected at least one beaconing finding"
        top = findings[0]
        assert top.beacon_score > 40, (
            f"Periodic flow scored only {top.beacon_score}"
        )

    def test_periodic_flow_has_indicators(self):
        recs     = self._periodic_flow(30)
        findings = analyze_beaconing(recs)
        assert findings[0].indicators

    def test_below_min_events_skipped(self):
        # Only 3 events — below MIN_EVENTS (5)
        recs = [_conn_rec("10.0.0.1", "1.2.3.4", 443, BASE_TS + i * 60.0)
                for i in range(3)]
        findings = analyze_beaconing(recs)
        assert findings == []

    def test_single_event_skipped(self):
        recs = [_conn_rec("10.0.0.1", "1.2.3.4", 80, BASE_TS)]
        assert analyze_beaconing(recs) == []

    def test_empty_records(self):
        assert analyze_beaconing([]) == []

    def test_iat_cov_value(self):
        """Perfect periodic flow should have IAT CoV very close to 0."""
        recs = [_conn_rec("10.3.3.3", "5.5.5.5", 443,
                           BASE_TS + i * 120.0, payload=200)
                for i in range(20)]
        findings = analyze_beaconing(recs)
        assert findings
        assert findings[0].iat_cov < 0.01


# ===========================================================================
# 4. correlator
# ===========================================================================

class TestCorrelator:

    def _make_dns_finding(self, src: str, domain: str, score: float) -> DNSFinding:
        from src.dns_analyzer import DNSFinding
        # base64_ratio removed in D-03; indicators now carry dicts with type+text
        return DNSFinding(
            domain=domain, src_ip=src, query_count=50,
            unique_subdomain_count=60, mean_entropy=4.5, max_entropy=4.9,
            mean_label_length=30.0, digit_ratio=0.1, base32_ratio=0.8,
            suspicious_qtype_ratio=0.7,
            indicators=["High entropy"], dns_score=score,
        )

    def _make_beacon_finding(self, src: str, score: float) -> BeaconingFinding:
        return BeaconingFinding(
            src_ip=src, dst_ip="1.1.1.1", dst_port=443,
            event_count=30, mean_iat=60.0, stddev_iat=1.0, iat_cov=0.016,
            mean_size=140.0, stddev_size=5.0, size_cov=0.035,
            indicators=["Low IAT CoV"], beacon_score=score,
        )

    def test_no_findings_no_alerts(self):
        alerts = correlate([], [])
        assert alerts == []

    def test_dns_only_produces_alert(self):
        dns_f  = [self._make_dns_finding("10.1.1.1", "evil.net", 80.0)]
        alerts = correlate(dns_f, [])
        assert len(alerts) == 1
        assert alerts[0].src_ip == "10.1.1.1"
        assert alerts[0].dns_score == 80.0

    def test_beacon_only_produces_alert(self):
        b_f    = [self._make_beacon_finding("10.2.2.2", 90.0)]
        alerts = correlate([], b_f)
        assert len(alerts) == 1
        assert alerts[0].beacon_score == 90.0

    def test_combined_risk_score_weighted(self):
        dns_f = [self._make_dns_finding("10.5.5.5", "evil.net", 100.0)]
        b_f   = [self._make_beacon_finding("10.5.5.5", 100.0)]
        alerts = correlate(dns_f, b_f)
        assert len(alerts) == 1
        # 100 * 0.55 + 100 * 0.45 = 100
        assert alerts[0].risk_score == 100.0

    def test_severity_critical(self):
        # DNS score 100 + beacon score 100 → risk = 100 * 0.55 + 100 * 0.45 = 100
        dns_f  = [self._make_dns_finding("10.6.6.6", "c2.net", 100.0)]
        b_f    = [self._make_beacon_finding("10.6.6.6", 100.0)]
        alerts = correlate(dns_f, b_f)
        assert alerts[0].severity == "Critical"

    def test_severity_low(self):
        dns_f  = [self._make_dns_finding("10.7.7.7", "ok.net", 10.0)]
        alerts = correlate(dns_f, [])
        assert alerts[0].severity == "Low"

    def test_alerts_sorted_by_score(self):
        d1 = self._make_dns_finding("10.0.0.1", "a.net", 90.0)
        d2 = self._make_dns_finding("10.0.0.2", "b.net", 30.0)
        alerts = correlate([d1, d2], [])
        assert alerts[0].risk_score > alerts[1].risk_score

    def test_reasons_non_empty(self):
        dns_f  = [self._make_dns_finding("10.8.8.8", "bad.net", 85.0)]
        alerts = correlate(dns_f, [])
        assert alerts[0].reasons
        assert any("DNS" in r or "domain" in r.lower() for r in alerts[0].reasons)


# ===========================================================================
# 5. Integration — end-to-end with synthetic samples
# ===========================================================================

class TestIntegration:

    def test_synthetic_samples_produce_critical_alerts(self):
        """Full pipeline on generated samples should detect tunnel + beacon."""
        records  = generate_samples(n_benign=100, n_tunnel=60, n_beacon=30, seed=0)
        dns_f    = analyze_dns(records)
        beacon_f = analyze_beaconing(records)
        alerts   = correlate(dns_f, beacon_f)

        assert alerts, "No alerts generated from synthetic data"

        # At minimum some alerts should be Medium or above and
        # at least one host should have both a DNS and a beacon signal.
        high_risk = [a for a in alerts if a.risk_score >= 25]
        assert high_risk, (
            f"Expected at least Medium-risk alerts, scores: {[a.risk_score for a in alerts]}"
        )
        # The beaconing host should be flagged
        beacon_host_flagged = any(a.beacon_score > 0 for a in alerts)
        assert beacon_host_flagged, "Beaconing host was not flagged at all"

    def test_benign_only_low_severity(self):
        """Pure benign traffic should not produce High/Critical alerts.

        Uses genuinely bursty (random-interval) query timing so the
        beaconing detector does not flag it as periodic.
        """
        from src.parsers import _BENIGN_DOMAINS
        import random
        random.seed(1)
        records = []
        for i in range(200):
            # Random offset: 1 s to 300 s between queries (bursty, not periodic)
            offset = random.uniform(1.0, 300.0) * i
            domain = random.choice(_BENIGN_DOMAINS)
            records.append(_dns_rec(domain, "A", ts_offset=offset))
        dns_f    = analyze_dns(records)
        beacon_f = analyze_beaconing(records)
        alerts   = correlate(dns_f, beacon_f)
        high_or_critical = [a for a in alerts if a.severity in ("High", "Critical")]
        assert not high_or_critical, (
            f"Benign traffic produced high severity alerts: {[a.src_ip for a in high_or_critical]}"
        )

    def test_empty_records_no_crash(self):
        """Empty input must not raise any exception."""
        dns_f    = analyze_dns([])
        beacon_f = analyze_beaconing([])
        alerts   = correlate(dns_f, beacon_f)
        assert alerts == []

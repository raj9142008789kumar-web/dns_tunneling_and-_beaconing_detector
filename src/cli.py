"""
cli.py — Command-line entry point for the DNS Tunneling & Beaconing Detector.

Security fixes applied
----------------------
  P-04   Output paths are canonicalised (os.path.realpath) before writing.
  CLI-01 Domain/IP strings are escaped in Markdown table cells (| and newlines).
  CLI-02 --input and --generate-samples are mutually exclusive via argparse group.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import textwrap
from dataclasses import asdict
from typing import List

from .parsers            import generate_samples, parse_file, records_to_csv_string
from .dns_analyzer       import analyze_dns
from .beaconing_analyzer import analyze_beaconing
from .correlator         import Alert, correlate


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------

def _alert_to_dict(alert: Alert) -> dict:
    return {
        "src_ip":          alert.src_ip,
        "risk_score":      alert.risk_score,
        "severity":        alert.severity,
        "dns_score":       alert.dns_score,
        "beacon_score":    alert.beacon_score,
        "domains":         alert.domains,
        "reasons":         alert.reasons,
        "dns_findings":    [asdict(f) for f in alert.dns_findings],
        "beacon_findings": [asdict(f) for f in alert.beacon_findings],
    }


def _alerts_to_json(alerts: List[Alert]) -> str:
    return json.dumps([_alert_to_dict(a) for a in alerts], indent=2)


# CLI-01: escape Markdown table cell content
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

def _md_escape(value: str) -> str:
    """Escape pipe chars and strip control characters for Markdown table safety."""
    value = _CTRL_RE.sub(" ", value)      # remove control / newline chars
    value = value.replace("|", r"\|")     # escape pipe — table cell delimiter
    return value.strip()


def _alerts_to_markdown(alerts: List[Alert]) -> str:
    lines = [
        "# DNS Tunneling & Beaconing Detector — Report",
        "",
        f"**Total alerts:** {len(alerts)}",
        "",
    ]

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for a in alerts:
        severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1

    lines += [
        "## Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ("Critical", "High", "Medium", "Low"):
        lines.append(f"| {sev} | {severity_counts.get(sev, 0)} |")
    lines += ["", "---", ""]

    for i, a in enumerate(alerts, 1):
        # CLI-01: sanitise all user-data values before Markdown embedding
        safe_ip      = _md_escape(a.src_ip)
        safe_domains = _md_escape(", ".join(a.domains) or "—")
        lines += [
            f"## Alert {i} — {safe_ip}",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Severity** | {a.severity} |",
            f"| **Risk Score** | {a.risk_score:.1f} / 100 |",
            f"| **DNS Score** | {a.dns_score:.1f} |",
            f"| **Beacon Score** | {a.beacon_score:.1f} |",
            f"| **Flagged Domains** | {safe_domains} |",
            "",
            "### Reasons",
            "",
        ]
        for reason in a.reasons:
            safe_reason = _md_escape(reason)
            if safe_reason.startswith("  \\u2192") or safe_reason.startswith("  ->"):
                lines.append(f"  - {safe_reason.strip()}")
            else:
                lines.append(f"- {safe_reason}")
        lines.append("")

        if a.dns_findings:
            top = max(a.dns_findings, key=lambda f: f.dns_score)
            lines += [
                "### Top DNS Finding",
                "",
                f"- Domain: `{_md_escape(top.domain)}`",
                f"- Queries: {top.query_count}",
                f"- Unique subdomains: {top.unique_subdomain_count}",
                f"- Mean entropy: {top.mean_entropy:.3f} bits",
                f"- Max entropy: {top.max_entropy:.3f} bits",
                f"- Mean label length: {top.mean_label_length:.1f} chars",
                f"- Suspicious query type ratio: {top.suspicious_qtype_ratio:.1%}",
                "",
            ]

        if a.beacon_findings:
            top = max(a.beacon_findings, key=lambda f: f.beacon_score)
            lines += [
                "### Top Beaconing Finding",
                "",
                f"- Flow: `{_md_escape(top.src_ip)}` → `{_md_escape(top.dst_ip)}:{top.dst_port}`",
                f"- Events: {top.event_count}",
                f"- Mean IAT: {top.mean_iat:.3f}s  (σ={top.stddev_iat:.3f}s, CoV={top.iat_cov:.4f})",
                f"- Mean payload: {top.mean_size:.0f} bytes  (σ={top.stddev_size:.0f}, CoV={top.size_cov:.4f})",
                "",
            ]

        lines.append("---")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Output path safety  (P-04)
# ---------------------------------------------------------------------------

def _safe_output_path(path: str) -> str:
    """Canonicalise output path.  P-04 fix."""
    return os.path.realpath(path)


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def run_pipeline(records):
    dns_findings    = analyze_dns(records)
    beacon_findings = analyze_beaconing(records)
    alerts          = correlate(dns_findings, beacon_findings)
    return alerts


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns_beaconing_detector",
        description="Detect DNS tunneling and C2 beaconing in traffic logs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python -m src.cli --generate-samples --output-json samples.json
              python -m src.cli --input traffic.csv --output-json results.json
              python -m src.cli --input traffic.csv --output-md report.md
        """),
    )

    # CLI-02: mutually exclusive input group
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        "--input", "-i",
        metavar="FILE",
        help="Input file (CSV, JSONL, or PCAP).",
    )
    input_group.add_argument(
        "--generate-samples",
        action="store_true",
        help="Generate synthetic sample data (benign + tunneling + beaconing) and analyse it.",
    )

    parser.add_argument(
        "--output-json", "-j",
        metavar="FILE",
        help="Write JSON alert report to this file.",
    )
    parser.add_argument(
        "--output-md", "-m",
        metavar="FILE",
        help="Write Markdown alert report to this file.",
    )
    parser.add_argument(
        "--samples-csv",
        metavar="FILE",
        help="When used with --generate-samples, also write the raw sample CSV to this path.",
    )
    parser.add_argument(
        "--min-severity",
        choices=["Low", "Medium", "High", "Critical"],
        default="Low",
        help="Only print/export alerts at or above this severity (default: Low).",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args   = parser.parse_args(argv)

    # --- Load records ---
    if args.generate_samples:
        print("[*] Generating synthetic sample data …")
        records = generate_samples()
        print(f"[*] Generated {len(records)} records.")
        if args.samples_csv:
            out_path = _safe_output_path(args.samples_csv)
            csv_text = records_to_csv_string(records)
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(csv_text)
            print(f"[*] Sample CSV written to: {out_path}")
    else:
        print(f"[*] Parsing: {args.input}")
        records = parse_file(args.input)   # parse_file canonicalises path (P-03)
        print(f"[*] Loaded {len(records)} records.")

    if not records:
        print("[!] No records found — nothing to analyse.", file=sys.stderr)
        sys.exit(1)

    # --- Run analysis ---
    print("[*] Running DNS analysis …")
    dns_findings = analyze_dns(records)
    print(f"    Found {len(dns_findings)} domain finding(s).")

    print("[*] Running beaconing analysis …")
    beacon_findings = analyze_beaconing(records)
    print(f"    Found {len(beacon_findings)} beaconing flow(s).")

    print("[*] Correlating findings …")
    alerts = correlate(dns_findings, beacon_findings)
    min_order = _SEVERITY_ORDER[args.min_severity]
    alerts = [a for a in alerts if _SEVERITY_ORDER.get(a.severity, 0) >= min_order]
    print(f"    {len(alerts)} alert(s) at severity >= {args.min_severity}.")

    # --- Console summary ---
    print()
    print("=" * 60)
    print("  ALERT SUMMARY")
    print("=" * 60)
    if not alerts:
        print("  No alerts.")
    for a in alerts:
        print(f"  [{a.severity:8s}] {a.src_ip:<18s}  score={a.risk_score:.1f}")
        for reason in a.reasons:
            safe = reason.replace("\u2192", "->")
            if not safe.startswith("  ->"):
                print(f"    {safe}")
        print()

    # --- Output files  (P-04: canonicalise all output paths) ---
    if args.output_json:
        out_path  = _safe_output_path(args.output_json)
        json_text = _alerts_to_json(alerts)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(json_text)
        print(f"[*] JSON report written to: {out_path}")

    if args.output_md:
        out_path = _safe_output_path(args.output_md)
        md_text  = _alerts_to_markdown(alerts)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(md_text)
        print(f"[*] Markdown report written to: {out_path}")


if __name__ == "__main__":
    main()

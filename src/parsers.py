"""
parsers.py — DNS query log and PCAP parsers, plus synthetic data generator.

Supported input formats:
  - CSV  (columns: timestamp, src_ip, dst_ip, dst_port, query_name,
                    query_type, payload_bytes)
  - JSONL (one JSON object per line, same keys)
  - PCAP  (requires scapy or dpkt; graceful fallback if neither installed)

Synthetic generator produces a mix of:
  - Benign DNS traffic
  - DNS tunneling sessions (high-entropy subdomains, TXT queries)
  - Periodic C2 beaconing (low-jitter IATs, consistent payload sizes)

Security hardening
------------------
  P-01  File size capped at MAX_FILE_BYTES (512 MB) before opening.
  P-02  Record count capped at MAX_RECORDS (5 000 000).
  P-03  Input paths are canonicalised (os.path.realpath) — callers must
        validate the resulting path is within an allowed root if needed.
  P-05  PCAP parser catches only specific dpkt/struct exceptions; MemoryError
        and SystemExit are always re-raised.
  P-06  random module is used only for simulation; os.urandom for crypto bytes.
  P-07  CSV output sanitises leading formula-injection characters.
  B-01  src_ip / dst_ip are validated with ipaddress.ip_address().
  B-02  Timestamps must lie in [MIN_TS, MAX_TS] (year 2000–2100).
  T-03  Synthetic C2 IP uses RFC 5737 TEST-NET (192.0.2.1).
  T-04  Synthetic tunnel domain uses .invalid TLD (RFC 2606).
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import os
import random       # NOTE: intentional — simulation only, not crypto
import string
import time
from dataclasses import dataclass
from typing import List, Optional


# ---------------------------------------------------------------------------
# Safety limits  (P-01, P-02)
# ---------------------------------------------------------------------------

MAX_FILE_BYTES: int   = 512 * 1024 * 1024    # 512 MB
MAX_RECORDS:    int   = 5_000_000
MAX_FLOW_RECORDS: int = 100_000               # used by beaconing analyser

# Timestamp bounds  (B-02) — year 2000 to year 2100
MIN_TS: float = 946_684_800.0
MAX_TS: float = 4_102_444_800.0


# ---------------------------------------------------------------------------
# Data record
# ---------------------------------------------------------------------------

@dataclass
class TrafficRecord:
    timestamp:     float   # Unix epoch seconds
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    query_name:    str     # FQDN (empty string for non-DNS records)
    query_type:    str     # e.g. "A", "TXT", "NULL"; empty for non-DNS
    payload_bytes: int     # payload size in bytes


# ---------------------------------------------------------------------------
# CSV / JSONL parsers
# ---------------------------------------------------------------------------

def _validate_ip(raw: str) -> str:
    """Return canonical IP string, or raise ValueError for invalid input.
    Accepts IPv4 and IPv6.  B-01 fix.
    """
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        raise ValueError(f"Invalid IP address: {raw!r}")


def _coerce_record(row: dict) -> Optional[TrafficRecord]:
    """Convert a raw dict (from CSV or JSONL) to a TrafficRecord, or None.

    Returns None for:
      - non-numeric / out-of-range timestamps      (B-02)
      - invalid IP addresses                       (B-01)
      - other type coercion failures
    """
    try:
        ts = float(row.get("timestamp", 0))
        if not (MIN_TS <= ts <= MAX_TS):
            return None

        src = _validate_ip(str(row.get("src_ip", "")))
        dst = _validate_ip(str(row.get("dst_ip", "")))

        return TrafficRecord(
            timestamp=ts,
            src_ip=src,
            dst_ip=dst,
            dst_port=int(row.get("dst_port", 0)),
            query_name=str(row.get("query_name", "")),
            query_type=str(row.get("query_type", "")).upper(),
            payload_bytes=int(row.get("payload_bytes", 0)),
        )
    except (ValueError, TypeError):
        return None


def _check_file_size(path: str) -> None:
    """Raise ValueError if the file exceeds MAX_FILE_BYTES.  P-01 fix."""
    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        raise ValueError(
            f"Input file is {size / 1_048_576:.1f} MB, which exceeds the "
            f"safety limit of {MAX_FILE_BYTES // 1_048_576} MB."
        )


def parse_csv(path: str) -> List[TrafficRecord]:
    """Parse a CSV file into TrafficRecord objects.

    Enforces file-size (P-01) and record-count (P-02) limits.
    Skips malformed and invalid rows silently.
    """
    _check_file_size(path)
    records: List[TrafficRecord] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rec = _coerce_record(row)
            if rec is not None:
                records.append(rec)
            if len(records) >= MAX_RECORDS:
                break
    return records


def parse_jsonl(path: str) -> List[TrafficRecord]:
    """Parse a JSONL file into TrafficRecord objects.

    Enforces file-size (P-01) and record-count (P-02) limits.
    Skips malformed and invalid lines silently.
    """
    _check_file_size(path)
    records: List[TrafficRecord] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                rec = _coerce_record(row)
                if rec is not None:
                    records.append(rec)
            except json.JSONDecodeError:
                continue
            if len(records) >= MAX_RECORDS:
                break
    return records


def parse_records_from_string(text: str, fmt: str = "csv") -> List[TrafficRecord]:
    """Parse CSV or JSONL from an in-memory string (useful for testing).

    Applies record-count limit but no file-size limit (string already in RAM).
    """
    if fmt == "jsonl":
        records: List[TrafficRecord] = []
        for line in text.strip().splitlines():
            try:
                rec = _coerce_record(json.loads(line))
                if rec:
                    records.append(rec)
            except json.JSONDecodeError:
                continue
            if len(records) >= MAX_RECORDS:
                break
        return records
    # default: csv
    reader = csv.DictReader(io.StringIO(text))
    records = []
    for row in reader:
        rec = _coerce_record(row)
        if rec is not None:
            records.append(rec)
        if len(records) >= MAX_RECORDS:
            break
    return records


# ---------------------------------------------------------------------------
# Optional PCAP parser
# ---------------------------------------------------------------------------

def _try_parse_pcap_scapy(path: str) -> List[TrafficRecord]:
    from scapy.all import rdpcap, DNS, DNSQR, IP, UDP  # type: ignore
    records: List[TrafficRecord] = []
    pkts = rdpcap(path)
    for pkt in pkts:
        if not pkt.haslayer(IP):
            continue
        ts = float(pkt.time)
        src = pkt[IP].src
        dst = pkt[IP].dst
        dport = int(pkt[UDP].dport) if pkt.haslayer(UDP) else 0
        payload = len(bytes(pkt))
        qname = ""
        qtype = ""
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            raw = pkt[DNSQR].qname
            qname = raw.decode("utf-8", errors="ignore").rstrip(".")
            qtype = str(pkt[DNSQR].qtype)
        rec = _coerce_record({
            "timestamp": ts, "src_ip": src, "dst_ip": dst,
            "dst_port": dport, "query_name": qname,
            "query_type": qtype, "payload_bytes": payload,
        })
        if rec is not None:
            records.append(rec)
        if len(records) >= MAX_RECORDS:
            break
    return records


def _try_parse_pcap_dpkt(path: str) -> List[TrafficRecord]:
    """P-05: catch only specific parsing exceptions; re-raise MemoryError."""
    import dpkt       # type: ignore
    import socket
    import struct
    records: List[TrafficRecord] = []
    with open(path, "rb") as fh:
        try:
            pcap = dpkt.pcap.Reader(fh)
        except ValueError:
            pcap = dpkt.pcapng.Reader(fh)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data
                src = socket.inet_ntoa(ip.src)
                dst = socket.inet_ntoa(ip.dst)
                payload = len(buf)
                dport = 0
                qname = ""
                qtype = ""
                if isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    dport = udp.dport
                    try:
                        dns = dpkt.dns.DNS(udp.data)
                        if dns.qd:
                            qname = dns.qd[0].name
                            qtype = str(dns.qd[0].type)
                    except (dpkt.dpkt.NeedData, struct.error, ValueError):
                        pass
                rec = _coerce_record({
                    "timestamp": ts, "src_ip": src, "dst_ip": dst,
                    "dst_port": dport, "query_name": qname,
                    "query_type": qtype, "payload_bytes": payload,
                })
                if rec is not None:
                    records.append(rec)
            except (dpkt.dpkt.NeedData, struct.error, ValueError, AttributeError):
                # Skip malformed packets — do NOT swallow MemoryError
                continue
            if len(records) >= MAX_RECORDS:
                break
    return records


def parse_pcap(path: str) -> List[TrafficRecord]:
    """Parse a PCAP file. Tries scapy first, then dpkt.

    Raises ImportError with guidance if neither is installed.
    """
    _check_file_size(path)
    try:
        return _try_parse_pcap_scapy(path)
    except ImportError:
        pass
    try:
        return _try_parse_pcap_dpkt(path)
    except ImportError:
        raise ImportError(
            "PCAP parsing requires 'scapy' or 'dpkt'. "
            "Install with: pip install scapy   OR   pip install dpkt"
        )


def parse_file(path: str) -> List[TrafficRecord]:
    """Auto-detect format from file extension and parse.

    P-03: canonicalises path before use.
    """
    path = os.path.realpath(path)
    ext = os.path.splitext(path)[1].lower()
    if ext in (".pcap", ".pcapng", ".cap"):
        return parse_pcap(path)
    if ext == ".jsonl":
        return parse_jsonl(path)
    return parse_csv(path)


# ---------------------------------------------------------------------------
# Synthetic data generator
# ---------------------------------------------------------------------------

# T-03: Use RFC 5737 TEST-NET IP (never routes)
_C2_DST = "192.0.2.1"

# T-04: Use .invalid TLD (RFC 2606 — guaranteed never resolves)
_TUNNEL_DOMAIN = "tunnel.example.invalid"

_BENIGN_DOMAINS = [
    "www.google.com", "cdn.cloudflare.com", "api.github.com",
    "updates.microsoft.com", "ocsp.digicert.com", "s3.amazonaws.com",
    "fonts.googleapis.com", "ajax.googleapis.com", "static.example.com",
]

_BENIGN_QUERY_TYPES = ["A", "A", "A", "AAAA", "CNAME", "MX"]


def _random_ip(prefix: str = "10.0") -> str:
    # NOTE: random is intentional here — simulation only, not crypto (P-06)
    return f"{prefix}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def _encode_payload(length: int = 32) -> str:
    """Generate a Base32-looking subdomain label.
    Uses os.urandom for the actual bytes (crypto-quality).  P-06.
    """
    raw = os.urandom(length)
    return base64.b32encode(raw).decode().lower().rstrip("=")


def generate_samples(
    n_benign: int = 300,
    n_tunnel: int = 80,
    n_beacon: int = 60,
    seed: int = 42,
) -> List[TrafficRecord]:
    """Generate a synthetic mix of benign, DNS-tunnel, and beacon records.

    Returns a time-sorted list of TrafficRecord objects.
    seed controls random layout only; actual payload bytes come from os.urandom.
    """
    # NOTE: random used for simulation reproducibility only — not crypto (P-06)
    random.seed(seed)
    base_ts = time.time() - 3600
    records: List[TrafficRecord] = []

    # Benign traffic (uses RFC 1918 addresses)
    for _ in range(n_benign):
        ts  = base_ts + random.uniform(0, 3500)
        src = _random_ip("192.168")
        dst = random.choice(["8.8.8.8", "1.1.1.1", "8.8.4.4"])
        domain = random.choice(_BENIGN_DOMAINS)
        qtype  = random.choice(_BENIGN_QUERY_TYPES)
        payload = random.randint(60, 300)
        records.append(TrafficRecord(ts, src, dst, 53, domain, qtype, payload))

    # DNS tunneling
    tunnel_src = _random_ip("10.1")
    for _ in range(n_tunnel):
        ts    = base_ts + random.uniform(0, 3500)
        label = _encode_payload(random.randint(24, 48))
        fqdn  = f"{label}.{_TUNNEL_DOMAIN}"
        qtype = random.choice(["TXT", "NULL", "MX", "TXT", "TXT"])
        payload = random.randint(400, 900)
        records.append(TrafficRecord(ts, tunnel_src, "8.8.8.8", 53, fqdn, qtype, payload))

    # Periodic beaconing (C2 → RFC 5737 TEST-NET)
    beacon_src = _random_ip("10.2")
    beacon_interval = 60.0
    beacon_jitter   = 2.0
    for i in range(n_beacon):
        ts = base_ts + i * beacon_interval + random.uniform(-beacon_jitter, beacon_jitter)
        payload = random.randint(128, 148)
        records.append(TrafficRecord(ts, beacon_src, _C2_DST, 443, "", "CONN", payload))

    records.sort(key=lambda r: r.timestamp)
    return records


# ---------------------------------------------------------------------------
# Serialisers
# ---------------------------------------------------------------------------

_FORMULA_CHARS = frozenset("=+-@\t\r\n")


def _csv_safe(value: str) -> str:
    """P-07: prevent CSV formula injection.

    Prefixes values starting with formula-trigger characters with a tab,
    which Excel ignores but prevents formula execution.
    """
    if value and value[0] in _FORMULA_CHARS:
        return "\t" + value
    return value


def records_to_csv_string(records: List[TrafficRecord]) -> str:
    """Serialise records to a CSV string with formula-injection protection."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["timestamp", "src_ip", "dst_ip", "dst_port",
                     "query_name", "query_type", "payload_bytes"])
    for r in records:
        writer.writerow([
            r.timestamp,
            _csv_safe(r.src_ip),
            _csv_safe(r.dst_ip),
            r.dst_port,
            _csv_safe(r.query_name),
            _csv_safe(r.query_type),
            r.payload_bytes,
        ])
    return out.getvalue()


def records_to_jsonl_string(records: List[TrafficRecord]) -> str:
    lines = []
    for r in records:
        lines.append(json.dumps({
            "timestamp":     r.timestamp,
            "src_ip":        r.src_ip,
            "dst_ip":        r.dst_ip,
            "dst_port":      r.dst_port,
            "query_name":    r.query_name,
            "query_type":    r.query_type,
            "payload_bytes": r.payload_bytes,
        }))
    return "\n".join(lines)

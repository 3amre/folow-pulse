"""FlowPulse statistical NetFlow/IPFIX feature extractor and anomaly engine.

Zero-dependency implementation using only the Python 3 standard library.
Detects:
  - Port scans (destination port fan-out, Shannon entropy, SYN/RST ratio)
  - C2 periodic beaconing (inter-arrival time coefficient of variation & payload consistency)
  - Volume / flow spikes (population z-scores with variance floors)
  - Single-target SYN/RST floods
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import math
import os
import sqlite3
import statistics
import sys
import tempfile
import time
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    epoch_ts REAL NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    tcp_flags TEXT NOT NULL DEFAULT '',
    packets INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    label TEXT NOT NULL DEFAULT 'normal'
);
CREATE INDEX IF NOT EXISTS idx_flows_epoch ON flows(epoch_ts);
CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_flows_dst_port ON flows(dst_port);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    anomaly_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    score REAL NOT NULL,
    z_score REAL NOT NULL DEFAULT 0.0,
    dst_port_entropy REAL NOT NULL DEFAULT 0.0,
    syn_rst_ratio REAL NOT NULL DEFAULT 0.0,
    beacon_cv REAL DEFAULT NULL,
    unique_dst_ports INTEGER NOT NULL DEFAULT 0,
    unique_dst_ips INTEGER NOT NULL DEFAULT 0,
    flow_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anomalies_score ON anomalies(score DESC);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at TEXT NOT NULL,
    flows_analyzed INTEGER NOT NULL,
    anomalies_found INTEGER NOT NULL,
    mean_flows_per_ip REAL NOT NULL,
    std_flows_per_ip REAL NOT NULL,
    mean_bytes_per_ip REAL NOT NULL,
    std_bytes_per_ip REAL NOT NULL,
    duration_ms REAL NOT NULL
);
"""


def utc_now_iso() -> str:
    """Return current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect_db(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection configured for concurrent local reads/writes."""
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db(db_path: str) -> None:
    """Initialize SQLite schema and indexes if they do not exist."""
    with connect_db(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def shannon_entropy(counts: list[int]) -> float:
    """Compute Shannon entropy in bits for a discrete frequency distribution."""
    total = sum(counts)
    if total <= 0 or len(counts) <= 1:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def safe_z_score(value: float, mean: float, std: float, min_std: float = 1.0) -> float:
    """Compute a guarded z-score using a minimum standard-deviation floor."""
    denom = max(std, min_std)
    return (value - mean) / denom


def severity_from_score(score: float) -> str:
    """Map normalized 0-100 risk score to SOC severity tier."""
    if score >= 85.0:
        return "CRITICAL"
    if score >= 65.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def _is_syn_only(flags: str) -> bool:
    tokens = {t.strip().upper() for t in flags.replace(",", "-").split("-") if t.strip()}
    return "SYN" in tokens and "ACK" not in tokens


def _has_rst(flags: str) -> bool:
    tokens = {t.strip().upper() for t in flags.replace(",", "-").split("-") if t.strip()}
    return "RST" in tokens


def extract_ip_profiles(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate flow records into per-source-IP statistical behavioral profiles."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for flow in flows:
        grouped[flow["src_ip"]].append(flow)

    raw_profiles: list[dict[str, Any]] = []
    for src_ip, ip_flows in grouped.items():
        dst_ports = Counter()
        dst_ips = set()
        tcp_count = 0
        syn_only_count = 0
        rst_count = 0
        total_packets = 0
        total_bytes = 0

        for f in ip_flows:
            dst_ports[int(f["dst_port"])] += 1
            dst_ips.add(f["dst_ip"])
            total_packets += int(f["packets"])
            total_bytes += int(f["bytes"])
            if str(f["protocol"]).upper() == "TCP":
                tcp_count += 1
                flags = str(f.get("tcp_flags", ""))
                if _is_syn_only(flags):
                    syn_only_count += 1
                if _has_rst(flags):
                    rst_count += 1

        entropy = shannon_entropy(list(dst_ports.values()))
        syn_rst_ratio = (syn_only_count + rst_count) / max(tcp_count, 1) if tcp_count > 0 else 0.0
        avg_bpp = total_bytes / max(total_packets, 1)

        raw_profiles.append(
            {
                "src_ip": src_ip,
                "flow_count": len(ip_flows),
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "unique_dst_ports": len(dst_ports),
                "unique_dst_ips": len(dst_ips),
                "dst_port_entropy": round(entropy, 4),
                "tcp_flows": tcp_count,
                "syn_only_count": syn_only_count,
                "rst_count": rst_count,
                "syn_rst_ratio": round(syn_rst_ratio, 4),
                "avg_bytes_per_packet": round(avg_bpp, 2),
                "top_ports": [p for p, _ in dst_ports.most_common(5)],
            }
        )

    if not raw_profiles:
        return []

    flow_counts = [p["flow_count"] for p in raw_profiles]
    byte_totals = [p["total_bytes"] for p in raw_profiles]
    port_counts = [p["unique_dst_ports"] for p in raw_profiles]

    mean_flows = statistics.mean(flow_counts)
    std_flows = statistics.pstdev(flow_counts) if len(flow_counts) >= 2 else 0.0
    mean_bytes = statistics.mean(byte_totals)
    std_bytes = statistics.pstdev(byte_totals) if len(byte_totals) >= 2 else 0.0
    mean_ports = statistics.mean(port_counts)
    std_ports = statistics.pstdev(port_counts) if len(port_counts) >= 2 else 0.0

    for p in raw_profiles:
        p["z_flows"] = round(safe_z_score(p["flow_count"], mean_flows, std_flows, min_std=2.0), 3)
        p["z_bytes"] = round(safe_z_score(p["total_bytes"], mean_bytes, std_bytes, min_std=4096.0), 3)
        p["z_ports"] = round(safe_z_score(p["unique_dst_ports"], mean_ports, std_ports, min_std=2.0), 3)

    return raw_profiles


def detect_port_scans(profiles: list[dict[str, Any]], detected_at: str) -> list[dict[str, Any]]:
    """Detect vertical and horizontal port-scan behavior from IP behavioral profiles."""
    findings: list[dict[str, Any]] = []
    for p in profiles:
        u_ports = p["unique_dst_ports"]
        u_ips = p["unique_dst_ips"]
        entropy = p["dst_port_entropy"]
        syn_rst = p["syn_rst_ratio"]
        avg_bpp = p["avg_bytes_per_packet"]

        is_vertical_scan = u_ports >= 12 and entropy >= 3.0
        is_horizontal_scan = u_ips >= 8 and syn_rst >= 0.50
        is_stealth_scan = u_ports >= 8 and syn_rst >= 0.65 and avg_bpp <= 120.0

        if not (is_vertical_scan or is_horizontal_scan or is_stealth_scan):
            continue

        port_pts = min(40.0, (u_ports / 30.0) * 40.0)
        ip_pts = min(15.0, (u_ips / 10.0) * 15.0)
        entropy_pts = min(25.0, (entropy / 5.0) * 25.0)
        hygiene_pts = min(20.0, syn_rst * 20.0)
        z_bonus = min(8.0, max(0.0, p["z_ports"] - 1.5) * 2.5)

        score = port_pts + ip_pts + entropy_pts + hygiene_pts + z_bonus

        # False-positive suppression: full payload sessions with low SYN/RST failure rate
        if avg_bpp > 450.0 and syn_rst < 0.20:
            score -= 30.0

        score = round(max(0.0, min(100.0, score)), 2)
        if score < 35.0:
            continue

        findings.append(
            {
                "detected_at": detected_at,
                "src_ip": p["src_ip"],
                "anomaly_type": "PORT_SCAN",
                "severity": severity_from_score(score),
                "score": score,
                "z_score": p["z_ports"],
                "dst_port_entropy": entropy,
                "syn_rst_ratio": syn_rst,
                "beacon_cv": None,
                "unique_dst_ports": u_ports,
                "unique_dst_ips": u_ips,
                "flow_count": p["flow_count"],
                "total_bytes": p["total_bytes"],
                "summary": (
                    f"Port scan from {p['src_ip']}: {u_ports} dst ports across "
                    f"{u_ips} targets (H={entropy:.2f} bits, SYN/RST={syn_rst:.0%})"
                ),
                "evidence_json": json.dumps(
                    {
                        "unique_dst_ports": u_ports,
                        "unique_dst_ips": u_ips,
                        "dst_port_entropy": entropy,
                        "syn_rst_ratio": syn_rst,
                        "avg_bytes_per_packet": avg_bpp,
                        "z_ports": p["z_ports"],
                        "top_ports": p["top_ports"],
                    }
                ),
            }
        )
    return findings


def detect_syn_rst_floods(
    profiles: list[dict[str, Any]],
    port_scan_ips: set[str],
    detected_at: str,
) -> list[dict[str, Any]]:
    """Detect focused single/few-port SYN or RST flood anomalies."""
    findings: list[dict[str, Any]] = []
    for p in profiles:
        if p["src_ip"] in port_scan_ips:
            continue
        if p["tcp_flows"] >= 15 and p["syn_rst_ratio"] >= 0.72 and p["z_flows"] >= 1.5:
            score = round(
                min(
                    100.0,
                    42.0
                    + (p["syn_rst_ratio"] - 0.65) * 80.0
                    + min(28.0, max(0.0, p["z_flows"]) * 7.0),
                ),
                2,
            )
            findings.append(
                {
                    "detected_at": detected_at,
                    "src_ip": p["src_ip"],
                    "anomaly_type": "SYN_RST_FLOOD",
                    "severity": severity_from_score(score),
                    "score": score,
                    "z_score": p["z_flows"],
                    "dst_port_entropy": p["dst_port_entropy"],
                    "syn_rst_ratio": p["syn_rst_ratio"],
                    "beacon_cv": None,
                    "unique_dst_ports": p["unique_dst_ports"],
                    "unique_dst_ips": p["unique_dst_ips"],
                    "flow_count": p["flow_count"],
                    "total_bytes": p["total_bytes"],
                    "summary": (
                        f"SYN/RST flood from {p['src_ip']}: {p['tcp_flows']} TCP flows "
                        f"with {p['syn_rst_ratio']:.0%} unestablished/reset ratio (z={p['z_flows']:.2f})"
                    ),
                    "evidence_json": json.dumps(
                        {
                            "tcp_flows": p["tcp_flows"],
                            "syn_only_count": p["syn_only_count"],
                            "rst_count": p["rst_count"],
                            "syn_rst_ratio": p["syn_rst_ratio"],
                            "z_flows": p["z_flows"],
                            "top_ports": p["top_ports"],
                        }
                    ),
                }
            )
    return findings


def detect_volume_spikes(profiles: list[dict[str, Any]], detected_at: str) -> list[dict[str, Any]]:
    """Detect statistical byte-volume spikes / potential exfiltration bursts."""
    findings: list[dict[str, Any]] = []
    for p in profiles:
        if p["z_bytes"] >= 2.2 and p["total_bytes"] >= 250_000:
            score = round(min(100.0, 48.0 + (p["z_bytes"] - 2.0) * 14.0), 2)
            mb = p["total_bytes"] / (1024 * 1024)
            findings.append(
                {
                    "detected_at": detected_at,
                    "src_ip": p["src_ip"],
                    "anomaly_type": "VOLUME_SPIKE",
                    "severity": severity_from_score(score),
                    "score": score,
                    "z_score": p["z_bytes"],
                    "dst_port_entropy": p["dst_port_entropy"],
                    "syn_rst_ratio": p["syn_rst_ratio"],
                    "beacon_cv": None,
                    "unique_dst_ports": p["unique_dst_ports"],
                    "unique_dst_ips": p["unique_dst_ips"],
                    "flow_count": p["flow_count"],
                    "total_bytes": p["total_bytes"],
                    "summary": (
                        f"Byte volume spike on {p['src_ip']}: {mb:.2f} MB across "
                        f"{p['flow_count']} flows (z={p['z_bytes']:.2f})"
                    ),
                    "evidence_json": json.dumps(
                        {
                            "total_bytes": p["total_bytes"],
                            "z_bytes": p["z_bytes"],
                            "z_flows": p["z_flows"],
                            "avg_bytes_per_packet": p["avg_bytes_per_packet"],
                            "top_ports": p["top_ports"],
                        }
                    ),
                }
            )
    return findings


def detect_c2_beacons(flows: list[dict[str, Any]], detected_at: str) -> list[dict[str, Any]]:
    """Detect periodic C2 beaconing by evaluating IAT and payload consistency."""
    tuples: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for f in flows:
        tuples[(f["src_ip"], f["dst_ip"], int(f["dst_port"]))].append(f)

    findings: list[dict[str, Any]] = []
    for (src_ip, dst_ip, dst_port), group in tuples.items():
        if len(group) < 6:
            continue

        # Suppress NTP clock sync false positives unless payload is abnormally large
        if dst_port == 123 and statistics.mean(int(f["bytes"]) for f in group) < 256:
            continue

        ordered = sorted(group, key=lambda item: float(item["epoch_ts"]))
        iats = [
            float(ordered[i + 1]["epoch_ts"]) - float(ordered[i]["epoch_ts"])
            for i in range(len(ordered) - 1)
        ]
        # Filter simultaneous sub-0.5s packet duplicates
        iats = [dt for dt in iats if dt >= 0.5]
        if len(iats) < 5:
            continue

        iat_mean = statistics.mean(iats)
        if iat_mean < 3.0 or iat_mean > 3600.0:
            continue

        iat_std = statistics.stdev(iats) if len(iats) >= 2 else 0.0
        beacon_cv = iat_std / iat_mean

        byte_sizes = [float(f["bytes"]) for f in ordered]
        bytes_mean = statistics.mean(byte_sizes)
        bytes_std = statistics.stdev(byte_sizes) if len(byte_sizes) >= 2 else 0.0
        bytes_cv = bytes_std / max(bytes_mean, 1.0)

        if beacon_cv > 0.22 or bytes_cv > 0.45:
            continue

        regularity_pts = max(0.0, (1.0 - (beacon_cv / 0.25)) * 55.0)
        depth_pts = min(25.0, (len(ordered) / 20.0) * 25.0)
        payload_pts = max(0.0, (1.0 - (bytes_cv / 0.50)) * 20.0)
        score = round(max(0.0, min(100.0, regularity_pts + depth_pts + payload_pts)), 2)

        total_bytes = sum(int(f["bytes"]) for f in ordered)
        findings.append(
            {
                "detected_at": detected_at,
                "src_ip": src_ip,
                "anomaly_type": "C2_BEACON",
                "severity": severity_from_score(score),
                "score": score,
                "z_score": round(max(0.0, (0.25 - beacon_cv) * 20.0), 3),
                "dst_port_entropy": 0.0,
                "syn_rst_ratio": 0.0,
                "beacon_cv": round(beacon_cv, 4),
                "unique_dst_ports": 1,
                "unique_dst_ips": 1,
                "flow_count": len(ordered),
                "total_bytes": total_bytes,
                "summary": (
                    f"Periodic C2 beacon {src_ip} -> {dst_ip}:{dst_port}: "
                    f"{len(ordered)} callbacks every {iat_mean:.1f}s (CV={beacon_cv:.3f})"
                ),
                "evidence_json": json.dumps(
                    {
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "beacon_count": len(ordered),
                        "iat_mean_sec": round(iat_mean, 3),
                        "iat_std_sec": round(iat_std, 3),
                        "beacon_cv": round(beacon_cv, 4),
                        "bytes_mean": round(bytes_mean, 1),
                        "bytes_cv": round(bytes_cv, 4),
                    }
                ),
            }
        )
    return findings


def analyze_flows(db_path: str, persist: bool = True) -> dict[str, Any]:
    """Run full anomaly analysis pipeline on flows stored in SQLite."""
    t0 = time.perf_counter()
    init_db(db_path)

    with connect_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, epoch_ts, src_ip, dst_ip, src_port, dst_port,
                   protocol, tcp_flags, packets, bytes, duration_ms, label
            FROM flows
            ORDER BY epoch_ts ASC
            """
        ).fetchall()
        flows = [dict(r) for r in rows]

    detected_at = utc_now_iso()
    profiles = extract_ip_profiles(flows)
    port_scans = detect_port_scans(profiles, detected_at)
    port_scan_ips = {f["src_ip"] for f in port_scans}
    syn_floods = detect_syn_rst_floods(profiles, port_scan_ips, detected_at)
    vol_spikes = detect_volume_spikes(profiles, detected_at)
    beacons = detect_c2_beacons(flows, detected_at)

    all_anomalies = port_scans + beacons + vol_spikes + syn_floods
    all_anomalies.sort(key=lambda item: item["score"], reverse=True)

    flow_counts = [p["flow_count"] for p in profiles] or [0]
    byte_totals = [p["total_bytes"] for p in profiles] or [0]
    mean_flows = round(statistics.mean(flow_counts), 2)
    std_flows = round(statistics.pstdev(flow_counts) if len(flow_counts) >= 2 else 0.0, 2)
    mean_bytes = round(statistics.mean(byte_totals), 2)
    std_bytes = round(statistics.pstdev(byte_totals) if len(byte_totals) >= 2 else 0.0, 2)
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if persist:
        with connect_db(db_path) as conn:
            conn.execute("DELETE FROM anomalies")
            conn.executemany(
                """
                INSERT INTO anomalies (
                    detected_at, src_ip, anomaly_type, severity, score, z_score,
                    dst_port_entropy, syn_rst_ratio, beacon_cv, unique_dst_ports,
                    unique_dst_ips, flow_count, total_bytes, summary, evidence_json
                ) VALUES (
                    :detected_at, :src_ip, :anomaly_type, :severity, :score, :z_score,
                    :dst_port_entropy, :syn_rst_ratio, :beacon_cv, :unique_dst_ports,
                    :unique_dst_ips, :flow_count, :total_bytes, :summary, :evidence_json
                )
                """,
                all_anomalies,
            )
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    run_at, flows_analyzed, anomalies_found,
                    mean_flows_per_ip, std_flows_per_ip,
                    mean_bytes_per_ip, std_bytes_per_ip, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    detected_at,
                    len(flows),
                    len(all_anomalies),
                    mean_flows,
                    std_flows,
                    mean_bytes,
                    std_bytes,
                    duration_ms,
                ),
            )
            conn.commit()

    severity_counts = Counter(a["severity"] for a in all_anomalies)
    type_counts = Counter(a["anomaly_type"] for a in all_anomalies)

    return {
        "run_at": detected_at,
        "flows_analyzed": len(flows),
        "anomalies_found": len(all_anomalies),
        "duration_ms": duration_ms,
        "baseline": {
            "unique_src_ips": len(profiles),
            "mean_flows_per_ip": mean_flows,
            "std_flows_per_ip": std_flows,
            "mean_bytes_per_ip": mean_bytes,
            "std_bytes_per_ip": std_bytes,
        },
        "summary": {
            "by_severity": dict(severity_counts),
            "by_type": dict(type_counts),
        },
        "anomalies": all_anomalies,
        "top_ip_profiles": sorted(profiles, key=lambda x: x["total_bytes"], reverse=True)[:15],
    }


def run_self_test() -> int:
    """Execute deterministic end-to-end verification of anomaly detection math."""
    print("[FlowPulse Self-Test] Creating isolated temporary SQLite database...")
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "selftest.db")
        init_db(db_path)

        base_ts = 1765000000.0
        test_flows: list[tuple[Any, ...]] = []

        def add_flow(offset_s: float, src: str, dst: str, sport: int, dport: int,
                     proto: str, flags: str, pkts: int, byte_len: int, dur: int, label: str) -> None:
            ts = base_ts + offset_s
            iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            test_flows.append((iso, ts, src, dst, sport, dport, proto, flags, pkts, byte_len, dur, label))

        # 1. Normal background hosts (8 hosts, normal HTTPS/DNS traffic)
        normal_ports = [80, 443, 53, 8443]
        for host_idx in range(1, 9):
            src_ip = f"10.10.1.{10 + host_idx}"
            for j in range(10):
                dport = normal_ports[j % len(normal_ports)]
                proto = "UDP" if dport == 53 else "TCP"
                flags = "" if proto == "UDP" else "SYN-ACK-PSH"
                add_flow(j * 47.0 + host_idx * 3.0, src_ip, f"172.16.0.{(j % 4) + 1}",
                         40000 + j, dport, proto, flags, 12, 8400 + j * 150, 320, "normal")

        # 2. Port scan host: 32 distinct ports, SYN-only / RST flags, small packets
        for idx in range(32):
            flags = "SYN" if idx % 3 != 0 else "RST"
            add_flow(120.0 + idx * 0.4, "192.168.50.99", "10.10.1.5",
                     52000 + idx, 20 + idx * 37, "TCP", flags, 1, 60, 15, "port_scan")

        # 3. C2 periodic beacon: 15 callbacks every 30s (+/- 1s jitter)
        jitters = [0.0, 0.5, -0.4, 0.8, -0.6, 0.2, 0.4, -0.3, 0.7, -0.5, 0.1, 0.6, -0.2, 0.3, -0.1]
        for idx, jit in enumerate(jitters):
            add_flow(30.0 * idx + jit, "10.10.1.77", "198.51.100.44",
                     49152 + idx, 8443, "TCP", "SYN-ACK-PSH", 4, 256, 95, "c2_beacon")

        # 4. Volume / exfil spike: single host pushing 4.5 MB
        for idx in range(12):
            add_flow(500.0 + idx * 2.5, "10.10.2.88", "203.0.113.200",
                     55000 + idx, 443, "TCP", "SYN-ACK-PSH", 300, 380_000, 1400, "exfil_spike")

        with connect_db(db_path) as conn:
            conn.executemany(
                """
                INSERT INTO flows (
                    timestamp, epoch_ts, src_ip, dst_ip, src_port, dst_port,
                    protocol, tcp_flags, packets, bytes, duration_ms, label
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                test_flows,
            )
            conn.commit()

        report = analyze_flows(db_path, persist=True)
        anomalies = report["anomalies"]
        by_key = {(a["anomaly_type"], a["src_ip"]): a for a in anomalies}

        assert report["flows_analyzed"] == len(test_flows), "Flow count mismatch"
        assert ("PORT_SCAN", "192.168.50.99") in by_key, "Expected PORT_SCAN not detected"
        assert ("C2_BEACON", "10.10.1.77") in by_key, "Expected C2_BEACON not detected"
        assert ("VOLUME_SPIKE", "10.10.2.88") in by_key, "Expected VOLUME_SPIKE not detected"

        scan = by_key[("PORT_SCAN", "192.168.50.99")]
        beacon = by_key[("C2_BEACON", "10.10.1.77")]
        spike = by_key[("VOLUME_SPIKE", "10.10.2.88")]

        assert scan["dst_port_entropy"] >= 4.5, f"Unexpected scan entropy: {scan['dst_port_entropy']}"
        assert scan["syn_rst_ratio"] >= 0.9, f"Unexpected scan SYN/RST ratio: {scan['syn_rst_ratio']}"
        assert beacon["beacon_cv"] is not None and beacon["beacon_cv"] <= 0.05, (
            f"Unexpected beacon CV: {beacon['beacon_cv']}"
        )
        assert spike["z_score"] >= 2.2, f"Unexpected spike z-score: {spike['z_score']}"

        # Verify normal hosts did not trigger false positives
        normal_ips = {f"10.10.1.{10 + i}" for i in range(1, 9)}
        false_positives = [a for a in anomalies if a["src_ip"] in normal_ips]
        assert not false_positives, f"Unexpected false positives on normal hosts: {false_positives}"

        print(f"  Flows analyzed : {report['flows_analyzed']}")
        print(f"  Anomalies found: {report['anomalies_found']} (0 false positives)")
        for a in anomalies:
            print(f"  - [{a['severity']}] {a['anomaly_type']} | {a['src_ip']} | score={a['score']} | {a['summary']}")
        print("[FlowPulse Self-Test] ALL ASSERTIONS PASSED.")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FlowPulse NetFlow/IPFIX Anomaly Analyzer")
    parser.add_argument("--db", default="flowpulse.db", help="Path to SQLite database")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic analyzer self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    result = analyze_flows(args.db, persist=True)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

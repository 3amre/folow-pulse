"""FlowPulse multi-threaded HTTP server, REST API, and synthetic NetFlow simulator.

Zero-dependency implementation using Python 3 standard library only.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import random
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from analyzer import analyze_flows, connect_db, init_db, utc_now_iso


ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP"}
COMMON_SERVICE_PORTS = [80, 443, 53, 22, 123, 587, 993, 3306, 5432, 8080]
SCAN_TARGET_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
    512, 513, 514, 636, 993, 995, 1433, 1521, 2049, 2375, 3306, 3389,
    5432, 5900, 6379, 8000, 8080, 8443, 9000, 9200, 11211, 27017,
]


def _epoch_to_iso(epoch_ts: float) -> str:
    return datetime.fromtimestamp(epoch_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_normal_flows(now_ts: float, count: int = 240, rng: random.Random | None = None) -> list[tuple[Any, ...]]:
    """Generate realistic normal enterprise NetFlow records over the past 15 minutes."""
    r = rng or random.Random()
    internal_hosts = [f"10.10.1.{i}" for i in range(10, 26)] + [f"10.10.2.{i}" for i in range(10, 18)]
    internal_servers = ["10.10.10.5", "10.10.10.12", "10.10.10.20"]
    external_servers = ["172.217.14.206", "151.101.1.69", "104.16.132.229", "52.94.236.248", "13.107.42.14"]

    records: list[tuple[Any, ...]] = []
    for _ in range(count):
        ts = now_ts - r.uniform(15.0, 900.0)
        src_ip = r.choice(internal_hosts)
        dport = r.choices(
            [443, 80, 53, 123, 22, 5432, 8080, 587],
            weights=[45, 18, 15, 5, 5, 4, 5, 3],
            k=1,
        )[0]
        if dport in (53, 123):
            proto = "UDP"
            flags = ""
            dst_ip = r.choice(internal_servers if dport == 53 else ["129.6.15.28", "132.163.97.1"])
            pkts = r.randint(1, 3)
            byte_len = r.randint(64, 210) if dport == 53 else 96
            dur = r.randint(4, 45)
        elif dport in (22, 5432):
            proto = "TCP"
            flags = "SYN-ACK-PSH"
            dst_ip = r.choice(internal_servers)
            pkts = r.randint(8, 35)
            byte_len = r.randint(1200, 18500)
            dur = r.randint(120, 2400)
        else:
            proto = "TCP"
            flags = r.choice(["SYN-ACK-PSH", "SYN-ACK-FIN", "ACK-PSH"])
            dst_ip = r.choice(external_servers)
            pkts = r.randint(6, 42)
            byte_len = r.randint(900, 28000)
            dur = r.randint(80, 1800)

        sport = r.randint(32768, 60999)
        records.append((_epoch_to_iso(ts), ts, src_ip, dst_ip, sport, dport, proto, flags, pkts, byte_len, dur, "normal"))

    return records


def generate_attack_burst(attack_type: str, now_ts: float, rng: random.Random | None = None) -> list[tuple[Any, ...]]:
    """Generate synthetic attack telemetry for port_scan, c2_beacon, volume_spike, or mixed."""
    r = rng or random.Random()
    records: list[tuple[Any, ...]] = []

    if attack_type == "mixed":
        for sub in ("port_scan", "c2_beacon", "volume_spike"):
            records.extend(generate_attack_burst(sub, now_ts, r))
        return records

    if attack_type == "port_scan":
        scanner_ip = f"192.168.50.{r.randint(40, 220)}"
        targets = [f"10.10.10.{i}" for i in (5, 12, 20)]
        ports = r.sample(SCAN_TARGET_PORTS, k=min(30, len(SCAN_TARGET_PORTS)))
        start_ts = now_ts - 18.0
        for idx, dport in enumerate(ports):
            ts = start_ts + idx * 0.45 + r.uniform(0.0, 0.15)
            dst_ip = targets[idx % len(targets)]
            flags = "SYN" if idx % 4 != 0 else "RST"
            records.append(
                (
                    _epoch_to_iso(ts),
                    ts,
                    scanner_ip,
                    dst_ip,
                    r.randint(40000, 65000),
                    dport,
                    "TCP",
                    flags,
                    1,
                    r.randint(48, 68),
                    r.randint(4, 22),
                    "port_scan",
                )
            )
        return records

    if attack_type == "c2_beacon":
        infected_ip = f"10.10.1.{r.randint(150, 245)}"
        c2_ip = f"198.51.100.{r.randint(20, 210)}"
        c2_port = r.choice([8443, 4444, 9001])
        interval = r.choice([15.0, 20.0, 30.0])
        beacon_count = 16
        start_ts = now_ts - (interval * beacon_count)
        for idx in range(beacon_count):
            jitter = r.uniform(-0.8, 0.8)
            ts = start_ts + idx * interval + jitter
            records.append(
                (
                    _epoch_to_iso(ts),
                    ts,
                    infected_ip,
                    c2_ip,
                    r.randint(49152, 65000),
                    c2_port,
                    "TCP",
                    "SYN-ACK-PSH",
                    4,
                    r.randint(232, 276),
                    r.randint(65, 130),
                    "c2_beacon",
                )
            )
        return records

    if attack_type == "volume_spike":
        exfil_ip = f"10.10.2.{r.randint(140, 240)}"
        drop_ip = f"203.0.113.{r.randint(30, 220)}"
        start_ts = now_ts - 25.0
        for idx in range(14):
            ts = start_ts + idx * 1.6 + r.uniform(0.0, 0.3)
            records.append(
                (
                    _epoch_to_iso(ts),
                    ts,
                    exfil_ip,
                    drop_ip,
                    r.randint(50000, 62000),
                    443,
                    "TCP",
                    "SYN-ACK-PSH",
                    r.randint(260, 420),
                    r.randint(310_000, 490_000),
                    r.randint(900, 2200),
                    "exfil_spike",
                )
            )
        return records

    raise ValueError(f"Unsupported attack_type: {attack_type}")


def insert_flows(db_path: str, records: list[tuple[Any, ...]]) -> int:
    """Persist a batch of flow tuples into SQLite."""
    if not records:
        return 0
    with connect_db(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO flows (
                timestamp, epoch_ts, src_ip, dst_ip, src_port, dst_port,
                protocol, tcp_flags, packets, bytes, duration_ms, label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            records,
        )
        conn.commit()
    return len(records)


def seed_database_if_empty(db_path: str) -> dict[str, Any]:
    """Initialize SQLite schema and seed realistic normal + attack telemetry if empty."""
    init_db(db_path)
    with connect_db(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    if count > 0:
        return {"seeded": False, "existing_flows": count}

    rng = random.Random(42)
    now_ts = time.time()
    records = generate_normal_flows(now_ts, count=240, rng=rng)
    records.extend(generate_attack_burst("mixed", now_ts, rng=rng))
    inserted = insert_flows(db_path, records)
    report = analyze_flows(db_path, persist=True)
    return {
        "seeded": True,
        "inserted_flows": inserted,
        "anomalies_found": report["anomalies_found"],
    }


def _build_timeline(rows: list[sqlite3.Row], buckets: int = 24) -> list[dict[str, Any]]:
    """Aggregate flows into evenly spaced time buckets for the SVG chart."""
    if not rows:
        return []
    epochs = [float(r["epoch_ts"]) for r in rows]
    min_ts = min(epochs)
    max_ts = max(epochs)
    span = max(max_ts - min_ts, 60.0)
    bucket_width = span / buckets

    series = []
    for i in range(buckets):
        b_start = min_ts + i * bucket_width
        series.append(
            {
                "bucket_index": i,
                "epoch_ts": round(b_start, 2),
                "label": datetime.fromtimestamp(b_start, tz=timezone.utc).strftime("%H:%M:%S"),
                "total_flows": 0,
                "normal_flows": 0,
                "anomalous_flows": 0,
                "total_bytes": 0,
            }
        )

    for r in rows:
        idx = int((float(r["epoch_ts"]) - min_ts) / bucket_width)
        idx = max(0, min(buckets - 1, idx))
        bucket = series[idx]
        bucket["total_flows"] += 1
        bucket["total_bytes"] += int(r["bytes"])
        if str(r["label"]) == "normal":
            bucket["normal_flows"] += 1
        else:
            bucket["anomalous_flows"] += 1

    return series


class FlowPulseState:
    """Shared thread-safe runtime state for the HTTP server."""

    def __init__(self, db_path: str, web_dir: str) -> None:
        self.db_path = db_path
        self.web_dir = os.path.abspath(web_dir)
        self.started_at = time.time()
        self.lock = threading.Lock()


def make_handler(state: FlowPulseState) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to FlowPulseState."""

    class FlowPulseHandler(BaseHTTPRequestHandler):
        server_version = "FlowPulse/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Structured concise server log
            sys_msg = format % args
            print(f"[{utc_now_iso()}] {self.address_string()} - {sys_msg}")

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError:
                return {}
            if length <= 0:
                return {}
            if length > 1_048_576:
                raise ValueError("Payload exceeds 1 MB limit")
            raw = self.rfile.read(length)
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def _serve_static(self, req_path: str) -> None:
            rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
            candidate = os.path.abspath(os.path.join(state.web_dir, rel))
            if not (candidate == state.web_dir or candidate.startswith(state.web_dir + os.sep)):
                self._send_json(403, {"error": "Forbidden path"})
                return
            if not os.path.isfile(candidate):
                self._send_json(404, {"error": f"Not found: {req_path}"})
                return

            ctype, _ = mimetypes.guess_type(candidate)
            if candidate.endswith(".js"):
                ctype = "application/javascript; charset=utf-8"
            elif candidate.endswith(".css"):
                ctype = "text/css; charset=utf-8"
            elif candidate.endswith(".html"):
                ctype = "text/html; charset=utf-8"
            else:
                ctype = ctype or "application/octet-stream"

            with open(candidate, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._handle_health()
                return
            if path == "/api/flows":
                self._handle_get_flows(parse_qs(parsed.query))
                return
            if path == "/api/anomalies":
                self._handle_get_anomalies()
                return
            if path.startswith("/api/"):
                self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/flows/simulate":
                self._handle_simulate()
                return
            if path == "/api/analyze":
                self._handle_analyze()
                return

            self._send_json(404, {"error": f"Unknown API endpoint: {path}"})

        def _handle_health(self) -> None:
            import platform

            with connect_db(state.db_path) as conn:
                total_flows = conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
                total_anomalies = conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
                last_run = conn.execute(
                    "SELECT run_at, duration_ms, flows_analyzed, anomalies_found FROM analysis_runs ORDER BY id DESC LIMIT 1"
                ).fetchone()

            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "FlowPulse",
                    "uptime_seconds": round(time.time() - state.started_at, 2),
                    "python_version": platform.python_version(),
                    "db_path": os.path.abspath(state.db_path),
                    "total_flows": total_flows,
                    "total_anomalies": total_anomalies,
                    "last_analysis": dict(last_run) if last_run else None,
                    "timestamp": utc_now_iso(),
                },
            )

        def _handle_get_flows(self, params: dict[str, list[str]]) -> None:
            clauses: list[str] = []
            sql_args: list[Any] = []

            src_ip = params.get("src_ip", [""])[0].strip()
            dst_ip = params.get("dst_ip", [""])[0].strip()
            protocol = params.get("protocol", [""])[0].strip().upper()
            dst_port_raw = params.get("dst_port", [""])[0].strip()
            label = params.get("label", [""])[0].strip()
            search = params.get("search", [""])[0].strip()

            if src_ip:
                clauses.append("src_ip LIKE ?")
                sql_args.append(f"%{src_ip}%")
            if dst_ip:
                clauses.append("dst_ip LIKE ?")
                sql_args.append(f"%{dst_ip}%")
            if protocol and protocol in ALLOWED_PROTOCOLS:
                clauses.append("UPPER(protocol) = ?")
                sql_args.append(protocol)
            if dst_port_raw:
                try:
                    clauses.append("dst_port = ?")
                    sql_args.append(int(dst_port_raw))
                except ValueError:
                    self._send_json(400, {"error": "dst_port must be an integer"})
                    return
            if label:
                clauses.append("label = ?")
                sql_args.append(label)
            if search:
                clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR tcp_flags LIKE ? OR label LIKE ?)")
                like = f"%{search}%"
                sql_args.extend([like, like, like, like])

            try:
                limit = max(1, min(1000, int(params.get("limit", ["200"])[0])))
                offset = max(0, int(params.get("offset", ["0"])[0]))
            except ValueError:
                self._send_json(400, {"error": "limit and offset must be integers"})
                return

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

            with connect_db(state.db_path) as conn:
                total_flows = conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
                total_matching = conn.execute(
                    f"SELECT COUNT(*) FROM flows {where_sql}", sql_args
                ).fetchone()[0]
                flow_rows = conn.execute(
                    f"""
                    SELECT id, timestamp, epoch_ts, src_ip, dst_ip, src_port, dst_port,
                           protocol, tcp_flags, packets, bytes, duration_ms, label
                    FROM flows
                    {where_sql}
                    ORDER BY epoch_ts DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    [*sql_args, limit, offset],
                ).fetchall()
                all_timeline_rows = conn.execute(
                    "SELECT epoch_ts, bytes, label FROM flows ORDER BY epoch_ts ASC"
                ).fetchall()
                proto_rows = conn.execute(
                    "SELECT protocol, COUNT(*) AS cnt FROM flows GROUP BY protocol"
                ).fetchall()

            self._send_json(
                200,
                {
                    "total_flows": total_flows,
                    "total_matching": total_matching,
                    "limit": limit,
                    "offset": offset,
                    "flows": [dict(r) for r in flow_rows],
                    "timeline": _build_timeline(all_timeline_rows, buckets=24),
                    "protocol_breakdown": {r["protocol"]: r["cnt"] for r in proto_rows},
                },
            )

        def _handle_get_anomalies(self) -> None:
            with connect_db(state.db_path) as conn:
                rows = conn.execute(
                    """
                    SELECT id, detected_at, src_ip, anomaly_type, severity, score, z_score,
                           dst_port_entropy, syn_rst_ratio, beacon_cv, unique_dst_ports,
                           unique_dst_ips, flow_count, total_bytes, summary, evidence_json
                    FROM anomalies
                    ORDER BY score DESC, id ASC
                    """
                ).fetchall()
                last_run = conn.execute(
                    """
                    SELECT id, run_at, flows_analyzed, anomalies_found,
                           mean_flows_per_ip, std_flows_per_ip,
                           mean_bytes_per_ip, std_bytes_per_ip, duration_ms
                    FROM analysis_runs
                    ORDER BY id DESC LIMIT 1
                    """
                ).fetchone()

            anomalies = []
            for r in rows:
                item = dict(r)
                try:
                    item["evidence"] = json.loads(item["evidence_json"])
                except json.JSONDecodeError:
                    item["evidence"] = {}
                anomalies.append(item)

            by_sev = dict(Counter(a["severity"] for a in anomalies))
            by_type = dict(Counter(a["anomaly_type"] for a in anomalies))

            self._send_json(
                200,
                {
                    "total_anomalies": len(anomalies),
                    "summary": {
                        "by_severity": by_sev,
                        "by_type": by_type,
                    },
                    "last_run": dict(last_run) if last_run else None,
                    "anomalies": anomalies,
                },
            )

        def _handle_simulate(self) -> None:
            try:
                body = self._read_json_body()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"Invalid JSON request body: {exc}"})
                return

            attack_type = str(body.get("attack_type", "port_scan")).strip().lower()
            auto_analyze = bool(body.get("auto_analyze", True))

            if attack_type not in {"port_scan", "c2_beacon", "volume_spike", "mixed"}:
                self._send_json(
                    400,
                    {
                        "error": "attack_type must be one of: port_scan, c2_beacon, volume_spike, mixed"
                    },
                )
                return

            with state.lock:
                records = generate_attack_burst(attack_type, time.time())
                inserted = insert_flows(state.db_path, records)
                sample_ips = sorted({rec[2] for rec in records})
                analysis = analyze_flows(state.db_path, persist=True) if auto_analyze else None

            self._send_json(
                201,
                {
                    "status": "simulated",
                    "attack_type": attack_type,
                    "inserted_flows": inserted,
                    "sample_src_ips": sample_ips,
                    "analysis": analysis,
                },
            )

        def _handle_analyze(self) -> None:
            with state.lock:
                report = analyze_flows(state.db_path, persist=True)
            self._send_json(200, report)

    return FlowPulseHandler


def create_server(host: str = "127.0.0.1", port: int = 8081, db_path: str = "flowpulse.db",
                  web_dir: str = "web") -> ThreadingHTTPServer:
    """Build a configured ThreadingHTTPServer instance."""
    state = FlowPulseState(db_path=db_path, web_dir=web_dir)
    handler_cls = make_handler(state)
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), handler_cls)

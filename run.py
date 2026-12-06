"""FlowPulse 1-command launcher.

Initializes SQLite (flowpulse.db), seeds realistic normal + attack NetFlow/IPFIX
records if the database is empty, runs initial statistical anomaly detection,
and serves the dashboard and REST API on 127.0.0.1:8081.
"""

from __future__ import annotations

import argparse
import os
import sys

from analyzer import analyze_flows
from server import create_server, seed_database_if_empty


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "flowpulse.db")
DEFAULT_WEB_DIR = os.path.join(BASE_DIR, "web")


def main() -> int:
    parser = argparse.ArgumentParser(description="FlowPulse NetFlow/IPFIX Anomaly Platform")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8081, help="Bind port (default: 8081)")
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite database path")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Delete existing database before seeding fresh synthetic telemetry",
    )
    args = parser.parse_args()

    if args.reset and os.path.exists(args.db):
        os.remove(args.db)
        for suffix in ("-wal", "-shm"):
            sidecar = args.db + suffix
            if os.path.exists(sidecar):
                os.remove(sidecar)

    seed_info = seed_database_if_empty(args.db)
    if seed_info["seeded"]:
        print(
            f"[FlowPulse] Initialized {args.db} with {seed_info['inserted_flows']} "
            f"synthetic flows ({seed_info['anomalies_found']} anomalies detected)."
        )
    else:
        report = analyze_flows(args.db, persist=True)
        print(
            f"[FlowPulse] Loaded {args.db} ({seed_info['existing_flows']} flows, "
            f"{report['anomalies_found']} anomalies)."
        )

    server = create_server(
        host=args.host,
        port=args.port,
        db_path=args.db,
        web_dir=DEFAULT_WEB_DIR,
    )
    print(f"[FlowPulse] Dashboard & API live at http://{args.host}:{args.port}")
    print("[FlowPulse] Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[FlowPulse] Shutting down...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

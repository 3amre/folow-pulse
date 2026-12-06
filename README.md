# FlowPulse — Zero-Dependency NetFlow / IPFIX Anomaly & Port-Scan Detection Platform

FlowPulse is a self-contained Network Security & Data Engineering telemetry platform built exclusively with the **Python 3 standard library** and **vanilla HTML5 / CSS3 / ES6+ JavaScript** (custom inline SVG visualizations, SQLite persistence, zero external packages).

---

## 1. Architecture Overview

```text
+-------------------------------------------------------------------+
|  Browser SOC Dashboard (web/index.html, css/style.css, js/app.js) |
|  - Custom SVG 24-Bucket Traffic & Anomaly Burst Timeline          |
|  - Custom SVG Signal Scatter (z-score / entropy vs. risk score)   |
|  - Filterable NetFlow Table & One-Click Attack Simulators         |
+---------------------------------+---------------------------------+
                                  | HTTP / JSON (127.0.0.1:8081)
+---------------------------------v---------------------------------+
|  Multi-Threaded REST Server & Simulator (server.py)               |
|  - ThreadingHTTPServer + static asset handler                     |
|  - /api/health, /api/flows, /api/flows/simulate,                  |
|    /api/anomalies, /api/analyze                                   |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|  Statistical Anomaly Engine (analyzer.py)                         |
|  - Per-IP profile aggregation & population z-scores               |
|  - Shannon destination port entropy H(P) & SYN/RST ratio          |
|  - C2 periodic beacon IAT Coefficient of Variation (CV)            |
+---------------------------------+---------------------------------+
                                  | sqlite3 (WAL mode)
+---------------------------------v---------------------------------+
|  SQLite Telemetry Store (flowpulse.db)                            |
|  - Tables: flows, anomalies, analysis_runs                        |
+-------------------------------------------------------------------+
```

---

## 2. Quick Start

```bash
# 1. Start the platform (initializes SQLite, seeds realistic normal + attack flows if empty, runs analyzer)
python3 run.py

# Optional flags:
python3 run.py --port 8081 --reset

# 2. Open the SOC dashboard
# http://127.0.0.1:8081

# 3. Run the deterministic analyzer self-test
python3 analyzer.py --self-test
```

---

## 3. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service status, uptime, Python version, DB path, total flow/anomaly counts, and last analysis run metadata. |
| `GET` | `/api/flows` | Paginated NetFlow records + 24-bucket time-series (`timeline`) + protocol breakdown. Supports `src_ip`, `dst_ip`, `protocol`, `dst_port`, `label`, `search`, `limit`, `offset`. |
| `POST` | `/api/flows/simulate` | Injects synthetic attack traffic (`attack_type`: `port_scan` \| `c2_beacon` \| `volume_spike` \| `mixed`) and optionally triggers `analyze_flows`. |
| `GET` | `/api/anomalies` | Returns active detections sorted by `score DESC`, severity/type breakdowns, and latest `analysis_runs` row. |
| `POST` | `/api/analyze` | Recomputes statistical profiles, z-scores, entropy, SYN/RST ratios, and C2 IAT periodicity across all stored flows. |

---

## 4. Detection Math & Statistical Models (`analyzer.py`)

1. **Destination Port Shannon Entropy ($H(P)$)**
   $$H(P) = -\sum_{i=1}^{k} p_i \log_2(p_i), \quad p_i = \frac{\text{count}(\text{dst\_port}_i)}{N}$$
   - High entropy ($\ge 3.0$ bits) paired with broad port fan-out ($\ge 12$ distinct ports) identifies vertical/horizontal reconnaissance.

2. **SYN / RST Hygiene Ratio**
   $$\text{syn\_rst\_ratio} = \frac{N_{\text{syn\_only}} + N_{\text{rst}}}{\max(N_{\text{tcp}}, 1)}$$
   - Captures half-open scans and refused connections where full `SYN-ACK` handshakes fail to complete.

3. **Population Z-Scores with Variance Floors**
   $$z = \frac{x - \mu}{\max(\sigma, \sigma_{\min})}$$
   - Applied to flow counts ($\sigma_{\min} = 2.0$), byte totals ($\sigma_{\min} = 4096\text{ B}$), and unique destination ports ($\sigma_{\min} = 2.0$) to prevent division-by-zero or noisy alerts on small baselines.

4. **C2 Periodic Beacon Interval Variance (IAT)**
   - For each `(src_ip, dst_ip, dst_port)` tuple with $\ge 6$ flows, inter-arrival times $\Delta t_j = t_{j+1} - t_j$ ($\Delta t_j \ge 0.5\text{ s}$) are evaluated via:
     $$CV = \frac{\sigma_{\Delta t}}{\mu_{\Delta t}}$$
   - Flags periodic callbacks when $3.0\text{ s} \le \mu_{\Delta t} \le 3600\text{ s}$, $CV \le 0.22$, and payload size $CV_{\text{bytes}} \le 0.45$.

---

## 5. False-Positive Tuning Notes

- **Variance Floors (`min_std`)**: Prevents hyper-sensitive z-scores when the monitored subnet is quiet or homogeneous.
- **Volume Minimum Gate**: `VOLUME_SPIKE` requires both $z_{\text{bytes}} \ge 2.2$ and `total_bytes >= 250,000` so small diagnostic bursts do not page analysts.
- **Payload-Size Penalty on Port Scans**: High-fanout hosts with large average packet sizes (`avg_bytes_per_packet > 450` B) and low `syn_rst_ratio < 0.20` (e.g., legitimate proxies or health checkers completing full sessions) receive a `-30` score penalty.
- **Protocol Exemption for NTP (`dst_port == 123`)**: Low-byte periodic UDP/123 sync traffic is excluded from `C2_BEACON` alerts unless payload sizes exceed normal NTP packet bounds (`>= 256` B).
- **Production Extensions**: In live deployments, add allowlists for vulnerability scanners (Nessus/Qualys), load balancers, and CDN egress IPs, and replace global mean/std with rolling 7-day per-subnet EWMA baselines.

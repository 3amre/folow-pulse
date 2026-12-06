(() => {
  "use strict";

  const state = {
    health: null,
    flowsPayload: null,
    anomaliesPayload: null,
    debounceTimer: null,
  };

  const els = {
    healthDot: document.getElementById("healthDot"),
    healthText: document.getElementById("healthText"),
    toastBanner: document.getElementById("toastBanner"),
    kpiTotalFlows: document.getElementById("kpiTotalFlows"),
    kpiProtoSplit: document.getElementById("kpiProtoSplit"),
    kpiTotalAnomalies: document.getElementById("kpiTotalAnomalies"),
    kpiSeveritySplit: document.getElementById("kpiSeveritySplit"),
    kpiPeakScore: document.getElementById("kpiPeakScore"),
    kpiTopAttacker: document.getElementById("kpiTopAttacker"),
    kpiLatency: document.getElementById("kpiLatency"),
    kpiBaselineMeta: document.getElementById("kpiBaselineMeta"),
    timelineChartWrap: document.getElementById("timelineChartWrap"),
    scatterChartWrap: document.getElementById("scatterChartWrap"),
    anomaliesContainer: document.getElementById("anomaliesContainer"),
    lastRunStamp: document.getElementById("lastRunStamp"),
    flowsCountLabel: document.getElementById("flowsCountLabel"),
    flowsTableBody: document.getElementById("flowsTableBody"),
    filterSearch: document.getElementById("filterSearch"),
    filterProtocol: document.getElementById("filterProtocol"),
    filterLabel: document.getElementById("filterLabel"),
    filterPort: document.getElementById("filterPort"),
    btnClearFilters: document.getElementById("btnClearFilters"),
    btnAnalyze: document.getElementById("btnAnalyze"),
    svgTooltip: document.getElementById("svgTooltip"),
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function showToast(message, isError = false) {
    els.toastBanner.textContent = message;
    els.toastBanner.classList.toggle("error", isError);
    els.toastBanner.classList.remove("hidden");
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => {
      els.toastBanner.classList.add("hidden");
    }, 4500);
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function buildFlowsQuery() {
    const params = new URLSearchParams();
    params.set("limit", "200");
    const search = els.filterSearch.value.trim();
    const proto = els.filterProtocol.value.trim();
    const label = els.filterLabel.value.trim();
    const port = els.filterPort.value.trim();
    if (search) params.set("search", search);
    if (proto) params.set("protocol", proto);
    if (label) params.set("label", label);
    if (port) params.set("dst_port", port);
    return `/api/flows?${params.toString()}`;
  }

  async function refreshAll() {
    try {
      const [health, flowsPayload, anomaliesPayload] = await Promise.all([
        apiFetch("/api/health"),
        apiFetch(buildFlowsQuery()),
        apiFetch("/api/anomalies"),
      ]);
      state.health = health;
      state.flowsPayload = flowsPayload;
      state.anomaliesPayload = anomaliesPayload;

      renderHealth(health);
      renderKPIs(health, flowsPayload, anomaliesPayload);
      renderTimelineSvg(flowsPayload.timeline || []);
      renderScatterSvg(anomaliesPayload.anomalies || []);
      renderAnomalies(anomaliesPayload);
      renderFlowsTable(flowsPayload);
    } catch (err) {
      els.healthDot.classList.remove("online");
      els.healthDot.classList.add("offline");
      els.healthText.textContent = `Offline (${err.message})`;
      showToast(`API sync failed: ${err.message}`, true);
    }
  }

  function renderHealth(health) {
    els.healthDot.classList.remove("offline");
    els.healthDot.classList.add("online");
    els.healthText.textContent = `ONLINE · up ${Math.round(health.uptime_seconds)}s · Py ${health.python_version}`;
  }

  function renderKPIs(health, flowsPayload, anomaliesPayload) {
    els.kpiTotalFlows.textContent = Number(health.total_flows || 0).toLocaleString();
    const proto = flowsPayload.protocol_breakdown || {};
    els.kpiProtoSplit.textContent = `TCP ${proto.TCP || 0} · UDP ${proto.UDP || 0} · ICMP ${proto.ICMP || 0}`;

    const anomalies = anomaliesPayload.anomalies || [];
    const bySev = (anomaliesPayload.summary && anomaliesPayload.summary.by_severity) || {};
    els.kpiTotalAnomalies.textContent = String(anomaliesPayload.total_anomalies || 0);
    els.kpiSeveritySplit.textContent = `CRIT ${bySev.CRITICAL || 0} · HIGH ${bySev.HIGH || 0} · MED ${bySev.MEDIUM || 0}`;

    if (anomalies.length > 0) {
      const top = anomalies[0];
      els.kpiPeakScore.textContent = `${Number(top.score).toFixed(1)}/100`;
      els.kpiTopAttacker.textContent = `Top source: ${top.src_ip} (${top.anomaly_type})`;
    } else {
      els.kpiPeakScore.textContent = "0.0/100";
      els.kpiTopAttacker.textContent = "No active threats";
    }

    const lastRun = anomaliesPayload.last_run;
    if (lastRun) {
      els.kpiLatency.textContent = `${Number(lastRun.duration_ms).toFixed(1)} ms`;
      els.kpiBaselineMeta.textContent = `Mean flows/IP: ${lastRun.mean_flows_per_ip} (σ=${lastRun.std_flows_per_ip})`;
      els.lastRunStamp.textContent = `Last run: ${lastRun.run_at} (${lastRun.flows_analyzed} flows)`;
    } else {
      els.kpiLatency.textContent = "--";
      els.kpiBaselineMeta.textContent = "Mean flows/IP: --";
      els.lastRunStamp.textContent = "Last run: never";
    }
  }

  function attachTooltipHandlers(container) {
    const items = container.querySelectorAll("[data-tip]");
    items.forEach((node) => {
      node.addEventListener("mouseenter", (e) => {
        els.svgTooltip.textContent = node.getAttribute("data-tip");
        els.svgTooltip.classList.remove("hidden");
        positionTooltip(e);
      });
      node.addEventListener("mousemove", positionTooltip);
      node.addEventListener("mouseleave", () => {
        els.svgTooltip.classList.add("hidden");
      });
    });
  }

  function positionTooltip(e) {
    const pad = 14;
    const left = Math.min(window.innerWidth - 260, e.clientX + pad);
    const top = Math.max(10, e.clientY - 38);
    els.svgTooltip.style.left = `${left}px`;
    els.svgTooltip.style.top = `${top}px`;
  }

  function renderTimelineSvg(timeline) {
    if (!timeline.length) {
      els.timelineChartWrap.innerHTML = `<div class="empty-state">No flow telemetry available yet.</div>`;
      return;
    }

    const W = 740;
    const H = 230;
    const pad = { top: 18, right: 20, bottom: 30, left: 42 };
    const plotW = W - pad.left - pad.right;
    const plotH = H - pad.top - pad.bottom;

    const maxFlows = Math.max(5, ...timeline.map((b) => b.total_flows));
    const maxBytes = Math.max(1024, ...timeline.map((b) => b.total_bytes));
    const slotW = plotW / timeline.length;
    const barW = Math.max(6, slotW * 0.68);

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map((frac) => {
      const y = pad.top + plotH * (1 - frac);
      const val = Math.round(maxFlows * frac);
      return `
        <line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${W - pad.right}" y2="${y.toFixed(1)}"
              stroke="#1e2d48" stroke-dasharray="3,3" stroke-width="1"/>
        <text x="${pad.left - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end"
              fill="#64748b" font-size="10" font-family="monospace">${val}</text>
      `;
    }).join("");

    const bars = timeline.map((b, i) => {
      const x = pad.left + i * slotW + (slotW - barW) / 2;
      const normH = (b.normal_flows / maxFlows) * plotH;
      const anomH = (b.anomalous_flows / maxFlows) * plotH;
      const normY = pad.top + plotH - normH;
      const anomY = normY - anomH;
      const tip = `${b.label} UTC\nTotal: ${b.total_flows} flows\nNormal: ${b.normal_flows} | Anomalous: ${b.anomalous_flows}\nVolume: ${formatBytes(b.total_bytes)}`;

      const xAxisLabel = i % 4 === 0
        ? `<text x="${(x + barW / 2).toFixed(1)}" y="${H - 9}" text-anchor="middle" fill="#64748b" font-size="9.5" font-family="monospace">${escapeHtml(b.label.slice(0, 5))}</text>`
        : "";

      return `
        <g data-tip="${escapeHtml(tip)}" style="cursor: crosshair;">
          <rect x="${x.toFixed(1)}" y="${pad.top}" width="${barW.toFixed(1)}" height="${plotH}" fill="transparent"/>
          <rect x="${x.toFixed(1)}" y="${normY.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(0, normH).toFixed(1)}" rx="2" fill="#1d4ed8" opacity="0.88"/>
          ${anomH > 0 ? `<rect x="${x.toFixed(1)}" y="${anomY.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(2, anomH).toFixed(1)}" rx="2" fill="#f43f5e"/>` : ""}
          ${xAxisLabel}
        </g>
      `;
    }).join("");

    const linePts = timeline.map((b, i) => {
      const cx = pad.left + i * slotW + slotW / 2;
      const cy = pad.top + plotH - (b.total_bytes / maxBytes) * plotH;
      return `${cx.toFixed(1)},${cy.toFixed(1)}`;
    }).join(" ");

    els.timelineChartWrap.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Traffic timeline chart">
        ${gridLines}
        ${bars}
        <polyline points="${linePts}" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
      </svg>
    `;
    attachTooltipHandlers(els.timelineChartWrap);
  }

  function renderScatterSvg(anomalies) {
    if (!anomalies.length) {
      els.scatterChartWrap.innerHTML = `<div class="empty-state">No anomalies detected in current snapshot.</div>`;
      return;
    }

    const W = 480;
    const H = 230;
    const pad = { top: 18, right: 20, bottom: 32, left: 42 };
    const plotW = W - pad.left - pad.right;
    const plotH = H - pad.top - pad.bottom;

    const signals = anomalies.map((a) => Math.max(Math.abs(Number(a.z_score || 0)), Number(a.dst_port_entropy || 0)));
    const maxSig = Math.max(6, ...signals, 8);

    const sevColor = {
      CRITICAL: "#f43f5e",
      HIGH: "#f59e0b",
      MEDIUM: "#38bdf8",
      LOW: "#94a3b8",
    };

    const grid = [0, 25, 50, 75, 100].map((scoreVal) => {
      const y = pad.top + plotH * (1 - scoreVal / 100);
      return `
        <line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${W - pad.right}" y2="${y.toFixed(1)}"
              stroke="#1e2d48" stroke-dasharray="3,3" stroke-width="1"/>
        <text x="${pad.left - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end"
              fill="#64748b" font-size="10" font-family="monospace">${scoreVal}</text>
      `;
    }).join("");

    const points = anomalies.map((a) => {
      const sig = Math.max(Math.abs(Number(a.z_score || 0)), Number(a.dst_port_entropy || 0));
      const cx = pad.left + (Math.min(sig, maxSig) / maxSig) * plotW;
      const cy = pad.top + plotH * (1 - Math.min(100, Number(a.score || 0)) / 100);
      const r = Math.max(6, Math.min(14, 5 + Math.sqrt(Number(a.flow_count || 1))));
      const color = sevColor[a.severity] || "#38bdf8";
      const tip = `${a.anomaly_type} [${a.severity}]\nSource: ${a.src_ip}\nScore: ${a.score}/100\nSignal: ${sig.toFixed(2)} | Flows: ${a.flow_count}`;

      return `
        <g data-tip="${escapeHtml(tip)}" style="cursor: pointer;">
          <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${(r + 4).toFixed(1)}" fill="${color}" opacity="0.18"/>
          <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${r.toFixed(1)}" fill="${color}" stroke="#070b14" stroke-width="1.5"/>
        </g>
      `;
    }).join("");

    els.scatterChartWrap.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Anomaly signal scatter chart">
        ${grid}
        <text x="${(pad.left + plotW / 2).toFixed(1)}" y="${H - 8}" text-anchor="middle"
              fill="#64748b" font-size="10" font-family="monospace">Signal Magnitude (max |z-score|, H(port))</text>
        ${points}
      </svg>
    `;
    attachTooltipHandlers(els.scatterChartWrap);
  }

  function renderAnomalies(payload) {
    const list = payload.anomalies || [];
    if (!list.length) {
      els.anomaliesContainer.innerHTML = `<div class="empty-state">All monitored hosts are within statistical baseline thresholds.</div>`;
      return;
    }

    els.anomaliesContainer.innerHTML = list.map((a) => {
      const beaconMetric = a.beacon_cv !== null && a.beacon_cv !== undefined
        ? `<span>CV=${Number(a.beacon_cv).toFixed(3)}</span>`
        : "";
      return `
        <article class="anomaly-card sev-${escapeHtml(a.severity)}">
          <div class="anomaly-top">
            <div>
              <span class="pill pill-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
              <span class="type-tag">${escapeHtml(a.anomaly_type)}</span>
            </div>
            <span class="score-tag">${Number(a.score).toFixed(1)}<small>/100</small></span>
          </div>
          <button class="ip-link" data-filter-ip="${escapeHtml(a.src_ip)}" title="Filter flow table by ${escapeHtml(a.src_ip)}">
            ${escapeHtml(a.src_ip)}
          </button>
          <p class="anomaly-summary">${escapeHtml(a.summary)}</p>
          <div class="metrics-row">
            <span>z=${Number(a.z_score).toFixed(2)}</span>
            <span>H=${Number(a.dst_port_entropy).toFixed(2)}b</span>
            <span>SYN/RST=${Math.round(Number(a.syn_rst_ratio) * 100)}%</span>
            <span>ports=${a.unique_dst_ports}</span>
            <span>flows=${a.flow_count}</span>
            ${beaconMetric}
          </div>
        </article>
      `;
    }).join("");

    els.anomaliesContainer.querySelectorAll("[data-filter-ip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        els.filterSearch.value = btn.getAttribute("data-filter-ip") || "";
        refreshFlowsOnly();
      });
    });
  }

  function renderFlowsTable(payload) {
    const flows = payload.flows || [];
    els.flowsCountLabel.textContent = `Showing ${flows.length} of ${payload.total_matching} matching flows (${payload.total_flows} total in DB)`;

    if (!flows.length) {
      els.flowsTableBody.innerHTML = `<tr><td colspan="9" class="empty-state">No flows match your current filter.</td></tr>`;
      return;
    }

    els.flowsTableBody.innerHTML = flows.map((f) => {
      const lbl = escapeHtml(f.label || "normal");
      return `
        <tr>
          <td>${escapeHtml(f.timestamp)}</td>
          <td>${escapeHtml(f.src_ip)}:${f.src_port}</td>
          <td>${escapeHtml(f.dst_ip)}:${f.dst_port}</td>
          <td>${escapeHtml(f.protocol)}</td>
          <td>${escapeHtml(f.tcp_flags || "-")}</td>
          <td class="num">${f.packets}</td>
          <td class="num">${formatBytes(f.bytes)}</td>
          <td class="num">${f.duration_ms} ms</td>
          <td><span class="label-badge lbl-${lbl}">${lbl}</span></td>
        </tr>
      `;
    }).join("");
  }

  async function refreshFlowsOnly() {
    try {
      const flowsPayload = await apiFetch(buildFlowsQuery());
      state.flowsPayload = flowsPayload;
      renderFlowsTable(flowsPayload);
    } catch (err) {
      showToast(`Failed to filter flows: ${err.message}`, true);
    }
  }

  async function triggerSimulation(attackType, btn) {
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/flows/simulate", {
        method: "POST",
        body: JSON.stringify({ attack_type: attackType, auto_analyze: true }),
      });
      showToast(
        `Injected ${res.inserted_flows} ${attackType} flows (${res.sample_src_ips.join(", ")}) — ${res.analysis.anomalies_found} active anomalies.`
      );
      await refreshAll();
    } catch (err) {
      showToast(`Simulation failed: ${err.message}`, true);
    } finally {
      btn.disabled = false;
    }
  }

  async function triggerAnalysis() {
    els.btnAnalyze.disabled = true;
    try {
      const res = await apiFetch("/api/analyze", { method: "POST", body: "{}" });
      showToast(`Analysis complete in ${res.duration_ms} ms: ${res.anomalies_found} anomalies across ${res.flows_analyzed} flows.`);
      await refreshAll();
    } catch (err) {
      showToast(`Analysis error: ${err.message}`, true);
    } finally {
      els.btnAnalyze.disabled = false;
    }
  }

  function scheduleFilterRefresh() {
    window.clearTimeout(state.debounceTimer);
    state.debounceTimer = window.setTimeout(refreshFlowsOnly, 220);
  }

  function bindEvents() {
    document.querySelectorAll("[data-sim]").forEach((btn) => {
      btn.addEventListener("click", () => triggerSimulation(btn.getAttribute("data-sim"), btn));
    });
    els.btnAnalyze.addEventListener("click", triggerAnalysis);
    els.filterSearch.addEventListener("input", scheduleFilterRefresh);
    els.filterPort.addEventListener("input", scheduleFilterRefresh);
    els.filterProtocol.addEventListener("change", refreshFlowsOnly);
    els.filterLabel.addEventListener("change", refreshFlowsOnly);
    els.btnClearFilters.addEventListener("click", () => {
      els.filterSearch.value = "";
      els.filterProtocol.value = "";
      els.filterLabel.value = "";
      els.filterPort.value = "";
      refreshFlowsOnly();
    });
  }

  bindEvents();
  refreshAll();
})();

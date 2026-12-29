// Metrics Dashboard (pure DOM APIs).

function renderMetricsPanel(){
  const panel = document.getElementById("metricsPanel");
  clearEl(panel);
  const h = IR.health || {};

  const kpiGrid = el("div", "m-grid");
  const netTok = (h.net_token_delta || 0);
  const netStr = (netTok >= 0 ? "+" : "") + netTok + " tok";
  const stopStr = (h.stop_p95_ms || 0) > 0 ? ("stop p95 " + h.stop_p95_ms + "ms") : "stop p95 n/a";
  const hookStr = (h.hook_samples || 0) > 0
    ? ("pre p95 " + (h.pre_p95_ms || 0) + "ms | " + stopStr + ((h.stop_timeouts || 0) > 0 ? (" | timeouts " + h.stop_timeouts) : ""))
    : "hook latency n/a";
  const reworkVal = h.survival_insufficient ? "n/a" : Math.round((h.overall_rework_rate || 0) * 100) + "%";
  const digestSub = (h.digest_runs || 0) > 0
    ? ("digest 1-shot: " + Math.round((h.digest_1shot_rate || 0) * 100) + "% (" + h.digest_runs + " runs)")
    : "digest 1-shot: n/a";
  const catchSub = (h.autofixes_applied || 0) > 0 ? (hookStr + " | autofixes " + h.autofixes_applied) : hookStr;
  const jitTok = (h.jit_tokens_injected != null) ? h.jit_tokens_injected : (h.tokens_injected || 0);
  const tokSub = "saved " + (h.tokens_saved || 0) + " | recalled " + (h.tokens_recalled || 0) + " | jit " + jitTok + ((h.wrap_inflations || 0) > 0 ? (" | inflations " + h.wrap_inflations) : "");
  const kpis = [
    ["ROI Verdict", h.roi_verdict || "NEUTRAL", (h.total_sessions || 0) + " sessions | 1st-green " + (h.total_sessions ? Math.round((h.first_green_rate || 0) * 100) + "%" : "n/a")],
    ["Net Token Balance", netStr, tokSub],
    ["14d Rework Rate", reworkVal, h.survival_insufficient ? "need >=50 commits" : "lines rewritten <14d"],
    ["AST Clone Ratio", ((h.ast_clone_ratio || 0) * 100).toFixed(1) + "%", "MinHash structural dupes"],
    ["Prevented Defects", String(h.pre_ci_catches || 0), catchSub],
    ["Loop Breaks", String(h.loop_breaks || 0), digestSub]
  ];
  kpis.forEach(([label, val, sub]) => {
    const c = el("div", "m-card");
    c.appendChild(el("div", "muted", label));
    c.appendChild(el("div", "m-kpi", val));
    c.appendChild(el("div", "muted", sub));
    kpiGrid.appendChild(c);
  });
  panel.appendChild(kpiGrid);

  const row1 = el("div", "m-two");

  const trendCard = el("div", "m-card");
  trendCard.appendChild(el("h3", null, "8-Week ROI Trend (First-Green Rate)"));
  const weeks = h.weekly_trend || [];
  if (weeks.length >= 2) {
    const w = 480, ht = 120, pad = 20;
    const s = svgEl("svg", {viewBox: "0 0 " + w + " " + ht, width: "100%", height: "130"});
    [0, 0.5, 1].forEach(lvl => {
      const y = pad + (1 - lvl) * (ht - pad * 2);
      s.appendChild(svgEl("line", {x1: pad, y1: y, x2: w - pad, y2: y, stroke: cssVar("--border"), "stroke-dasharray": "3 3"}));
    });
    const pts = weeks.map((wk, i) => {
      const x = pad + (i / Math.max(1, weeks.length - 1)) * (w - pad * 2);
      const rate = Math.max(0, Math.min(1, wk.first_green_rate || 0));
      const y = pad + (1 - rate) * (ht - pad * 2);
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" ");
    s.appendChild(svgEl("polyline", {fill: "none", stroke: cssVar("--accent"), "stroke-width": 2.5, points: pts}));
    weeks.forEach((wk, i) => {
      const x = pad + (i / Math.max(1, weeks.length - 1)) * (w - pad * 2);
      const rate = Math.max(0, Math.min(1, wk.first_green_rate || 0));
      const y = pad + (1 - rate) * (ht - pad * 2);
      s.appendChild(svgEl("circle", {cx: x, cy: y, r: 3.5, fill: cssVar("--accent")}));
    });
    trendCard.appendChild(s);
    trendCard.appendChild(el("div", "muted mono", weeks[0].week + " .. " + weeks[weeks.length - 1].week + " (" + weeks.length + " weeks)"));
  } else {
    trendCard.appendChild(el("div", "muted", "Run loup check / loup wrap across >= 2 weeks to populate trend."));
  }
  row1.appendChild(trendCard);

  const taxCard = el("div", "m-card");
  taxCard.appendChild(el("h3", null, "Failure Taxonomy & Suppression Pressure"));
  const tax = h.failure_taxonomy || [];
  if (tax.length) {
    const maxCnt = Math.max(1, ...tax.map(t => t.count || 0));
    tax.forEach(t => {
      const row = el("div", "m-bar-row");
      row.appendChild(el("span", "mono", t.label));
      const track = el("div", "m-bar-track");
      const fill = el("div", "m-bar-fill");
      fill.style.width = Math.max(6, Math.round((t.count / maxCnt) * 100)) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "mono", String(t.count)));
      taxCard.appendChild(row);
    });
  } else {
    taxCard.appendChild(el("div", "muted", "No recorded failures yet."));
  }
  const sup = h.suppression_pressure || [];
  if (sup.length) {
    const sh = el("div", "muted", "Suppression Pressure:");
    sh.style.marginTop = "10px";
    taxCard.appendChild(sh);
    sup.forEach(s => taxCard.appendChild(el("span", "badge warn", s.label + ": " + s.count)));
  }
  row1.appendChild(taxCard);
  panel.appendChild(row1);

  const rhCard = el("div", "m-card");
  rhCard.appendChild(el("h3", null, "Rule Health"));
  const rh = h.rule_health || [];
  if (rh.length) {
    const tbl = el("table", "m-table");
    const thead = el("thead");
    const tr = el("tr");
    ["Rule", "Fired", "Fixed", "Overridden", "Status"].forEach(col => tr.appendChild(el("th", null, col)));
    thead.appendChild(tr); tbl.appendChild(thead);
    const tbody = el("tbody");
    rh.forEach(r => {
      const rtr = el("tr");
      rtr.appendChild(el("td", "mono", r.rule_id));
      rtr.appendChild(el("td", null, String(r.fired || 0)));
      rtr.appendChild(el("td", null, String(r.fixed || 0)));
      rtr.appendChild(el("td", null, String(r.overridden || 0)));
      const stTd = el("td");
      const cls = r.status && (r.status.indexOf("Noisy") >= 0 || r.status.indexOf("AUTO_DEMOTE") >= 0) ? "badge danger" : (r.status && r.status.indexOf("Dead") >= 0 ? "badge warn" : "badge");
      stTd.appendChild(el("span", cls, r.status || "Healthy"));
      rtr.appendChild(stTd);
      tbody.appendChild(rtr);
    });
    tbl.appendChild(tbody);
    rhCard.appendChild(tbl);
  } else {
    rhCard.appendChild(el("div", "muted", "No rule telemetry recorded yet."));
  }
  panel.appendChild(rhCard);
}

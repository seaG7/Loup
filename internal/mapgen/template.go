package mapgen

const mapHTMLTemplate = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Loup Architecture Map — __LOUP_TITLE__</title>
<style>
:root{--bg:#0b1120;--panel:#111827;--card:#1e293b;--border:#334155;--fg:#f1f5f9;--muted:#94a3b8;--accent:#38bdf8;--edge:#475569;--root:#0284c7;--found:#6366f1;--changed:#f59e0b;--hop1:#0ea5e9;--hop2:#64748b;--danger:#ef4444;--ok:#22c55e;--cochange:#a855f7}
[data-theme="light"]{--bg:#f8fafc;--panel:#ffffff;--card:#ffffff;--border:#cbd5e1;--fg:#0f172a;--muted:#64748b;--accent:#0284c7;--edge:#94a3b8;--root:#0369a1;--found:#4f46e5;--changed:#d97706;--hop1:#0284c7;--hop2:#64748b;--danger:#dc2626;--ok:#16a34a;--cochange:#9333ea}
*{box-sizing:border-box}html,body{margin:0;height:100%;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);overflow:hidden}
#app{display:grid;grid-template-rows:52px 1fr;grid-template-columns:1fr 330px;height:100%}
header{grid-column:1/3;display:flex;align-items:center;gap:8px;padding:0 12px;background:var(--panel);border-bottom:1px solid var(--border);font-size:13px}
.brand{font-weight:700;letter-spacing:.3px;color:var(--accent);margin-right:6px;white-space:nowrap}
.tabs{display:flex;gap:4px}
button,select,input{background:var(--card);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:5px 9px;font-size:12px}
button{cursor:pointer}button:hover{border-color:var(--accent)}button.active{background:var(--accent);color:#fff;border-color:var(--accent)}
input[type=search]{width:180px}
.spacer{flex:1}
#stage{position:relative;overflow:hidden;background:var(--bg);cursor:grab}
#stage.dragging{cursor:grabbing}
#stage svg{width:100%;height:100%;display:block;user-select:none}
#drillBanner{position:absolute;top:10px;left:12px;display:none;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:6px 10px;font-size:12px;z-index:5}
#legend{position:absolute;bottom:10px;left:12px;display:flex;gap:10px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:6px 10px;font-size:11px;color:var(--muted);z-index:4}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:4px;vertical-align:middle}
aside{background:var(--panel);border-left:1px solid var(--border);padding:12px;overflow-y:auto;font-size:12.5px;display:flex;flex-direction:column;gap:10px}
.sec{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:9px 10px}
.sec h3{margin:0 0 6px 0;font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:var(--muted)}
.kv{display:flex;justify-content:space-between;margin:3px 0}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}
.badge{display:inline-block;padding:1px 6px;border-radius:99px;font-size:11px;background:rgba(56,189,248,.16);color:var(--accent);margin:2px 4px 2px 0}
.badge.warn{background:rgba(245,158,11,.18);color:var(--changed)}.badge.danger{background:rgba(239,68,68,.18);color:var(--danger)}
.item{padding:4px 0;border-top:1px solid var(--border)}.item:first-of-type{border-top:0}
.muted{color:var(--muted)}
</style>
</head>
<body>
<div id="app">
  <header>
    <span class="brand">LOUP MAP</span>
    <span id="repoTitle" class="muted"></span>
    <div class="tabs">
      <button id="lens-arch" class="active">Architecture</button>
      <button id="lens-diff">Diff &amp; Blast</button>
      <button id="lens-health">Health &amp; Hotspots</button>
    </div>
    <select id="flowSelect" title="Trace execution flow"><option value="">Flow Tracer: All</option></select>
    <input id="searchBox" type="search" placeholder="Search domain/file (/)">
    <button id="toggleTrans" title="Toggle transitive edges">Transitive: Off</button>
    <div class="spacer"></div>
    <button id="btnZoomIn" title="Zoom in">+</button>
    <button id="btnZoomOut" title="Zoom out">-</button>
    <button id="btnFit" title="Fit to screen">Fit</button>
    <button id="btnSVG" title="Download SVG">SVG</button>
    <button id="btnPNG" title="Download PNG (offline)">PNG</button>
    <button id="btnTheme" title="Toggle Dark/Light">Theme</button>
  </header>
  <main id="stage">
    <div id="drillBanner"><button id="btnBack">Back to Overview</button><span id="drillTitle" class="mono"></span></div>
    <svg id="svg" xmlns="http://www.w3.org/2000/svg"></svg>
    <div id="legend"></div>
  </main>
  <aside id="inspector"></aside>
</div>
<script id="loup-ir" type="application/json">__LOUP_MAP_JSON__</script>
<script>
(function(){
"use strict";
const SVG_NS = "http://www.w3.org/2000/svg";
const IR = JSON.parse(document.getElementById("loup-ir").textContent);

const allNodes = [].concat(IR.composition_roots || [], IR.nodes || [], IR.shared_foundations || []);
const nodeByID = Object.create(null);
allNodes.forEach(n => { nodeByID[n.id] = n; });

const state = {
  lens: IR.has_diff ? "diff" : "arch",
  showTransitive: false,
  selectedID: null,
  drillDomain: null,
  flowID: "",
  query: "",
  tx: 0, ty: 0, scale: 1,
  contentW: Math.max(IR.width || 800, 300),
  contentH: Math.max(IR.height || 600, 300)
};

const svg = document.getElementById("svg");
const stage = document.getElementById("stage");
const inspector = document.getElementById("inspector");
const legend = document.getElementById("legend");
const drillBanner = document.getElementById("drillBanner");
const drillTitle = document.getElementById("drillTitle");
const flowSelect = document.getElementById("flowSelect");
const searchBox = document.getElementById("searchBox");

document.getElementById("repoTitle").textContent = IR.repo_name + (IR.scope ? " (" + IR.scope + ")" : "");
(IR.flows || []).forEach(f => {
  const opt = document.createElement("option");
  opt.value = f.id;
  opt.textContent = f.label;
  flowSelect.appendChild(opt);
});

function cssVar(name){ return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
function clearEl(el){ while (el.firstChild) el.removeChild(el.firstChild); }
function el(tag, cls, text){
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function svgEl(tag, attrs, text){
  const n = document.createElementNS(SVG_NS, tag);
  if (attrs) Object.keys(attrs).forEach(k => n.setAttribute(k, String(attrs[k])));
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function trunc(s, max){ return s && s.length > max ? s.slice(0, max - 1) + "\u2026" : (s || ""); }

function copyText(text){
  if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).catch(() => fallbackCopy(text)); return; }
  fallbackCopy(text);
}
function fallbackCopy(text){
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try { document.execCommand("copy"); } finally { document.body.removeChild(ta); }
}

function activeFlowSet(){
  if (!state.flowID) return null;
  const f = (IR.flows || []).find(x => x.id === state.flowID);
  return f ? new Set(f.domains || []) : null;
}

function nodeStroke(n){
  if (state.lens === "diff") {
    if (n.diff_status === "changed") return cssVar("--changed");
    if (n.diff_status === "hop1") return cssVar("--hop1");
    if (n.diff_status === "hop2") return cssVar("--hop2");
  }
  if (state.lens === "health") {
    if ((n.toxic_files && n.toxic_files.length) || (n.rework_rate || 0) >= 0.30) return cssVar("--danger");
    if ((n.rework_rate || 0) >= 0.15) return cssVar("--changed");
    return cssVar("--ok");
  }
  if (n.in_cycle) return cssVar("--danger");
  if (n.role === "composition_root") return cssVar("--root");
  if (n.role === "shared_foundation") return cssVar("--found");
  return cssVar("--border");
}

function updateButtons(){
  ["arch","diff","health"].forEach(l => {
    document.getElementById("lens-" + l).classList.toggle("active", state.lens === l);
  });
  document.getElementById("toggleTrans").textContent = "Transitive: " + (state.showTransitive ? "On" : "Off");
}

function renderLegend(){
  clearEl(legend);
  const items = state.lens === "diff"
    ? [["--changed","Changed"],["--hop1","1-Hop Blast"],["--hop2","2-Hop Blast"]]
    : state.lens === "health"
    ? [["--ok","Healthy (<15% rework)"],["--changed","Moderate (15-30%)"],["--danger","Hotspot (>=30% / >800 LOC)"],["--cochange","Hidden Co-Change"]]
    : [["--root","Composition Root"],["--found","Shared Foundation"],["--danger","Cycle (SCC)"],["--accent","Selected / Flow"]];
  items.forEach(([v, lbl]) => {
    const sp = el("span");
    const d = el("span", "dot"); d.style.background = cssVar(v);
    sp.appendChild(d); sp.appendChild(document.createTextNode(lbl));
    legend.appendChild(sp);
  });
}

function renderOverview(){
  clearEl(svg);
  drillBanner.style.display = "none";
  state.contentW = Math.max(IR.width || 800, 300);
  state.contentH = Math.max(IR.height || 600, 300);
  const defs = svgEl("defs");
  [["arrow", cssVar("--edge")], ["arrow-cycle", cssVar("--danger")], ["arrow-hi", cssVar("--accent")], ["arrow-co", cssVar("--cochange")]].forEach(([id, col]) => {
    const m = svgEl("marker", {id, viewBox:"0 0 10 10", refX:"9", refY:"5", markerWidth:"6", markerHeight:"6", orient:"auto-start-reverse"});
    m.appendChild(svgEl("path", {d:"M 0 1 L 10 5 L 0 9 z", fill:col}));
    defs.appendChild(m);
  });
  svg.appendChild(defs);

  const vp = svgEl("g", {id:"viewport", transform:"translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")"});
  svg.appendChild(vp);

  const flowSet = activeFlowSet();
  const q = state.query.trim().toLowerCase();
  // Always surface edges incident to a selected Root/Foundation or active Flow Tracer even when Transitive is Off!
  let edges;
  if (state.showTransitive) {
    edges = IR.all_edges || [];
  } else {
    const seenE = new Set();
    edges = [];
    (IR.edges || []).forEach(e => { const k = e.from + "\0" + e.to; seenE.add(k); edges.push(e); });
    if (state.selectedID || flowSet) {
      (IR.all_edges || []).forEach(e => {
        const k = e.from + "\0" + e.to;
        if (seenE.has(k)) return;
        const incSel = state.selectedID && (e.from === state.selectedID || e.to === state.selectedID);
        const incFlow = flowSet && flowSet.has(e.from) && flowSet.has(e.to);
        if (incSel || incFlow) { seenE.add(k); edges.push(e); }
      });
    }
  }

  // Build connected neighborhood for Click-to-Isolate
  let focusSet = null;
  if (state.selectedID && nodeByID[state.selectedID]) {
    focusSet = new Set([state.selectedID]);
    (IR.all_edges || []).forEach(e => {
      if (e.from === state.selectedID) focusSet.add(e.to);
      if (e.to === state.selectedID) focusSet.add(e.from);
    });
  }

  // Edges layer
  const edgeG = svgEl("g");
  edges.forEach(e => {
    const pts = e.points || [];
    if (pts.length < 2) return;
    let d = "M " + pts[0][0] + " " + pts[0][1];
    if (pts.length === 4) {
      d += " C " + pts[1][0] + " " + pts[1][1] + ", " + pts[2][0] + " " + pts[2][1] + ", " + pts[3][0] + " " + pts[3][1];
    } else {
      for (let i = 1; i < pts.length; i++) d += " L " + pts[i][0] + " " + pts[i][1];
    }
    const isSel = state.selectedID && (e.from === state.selectedID || e.to === state.selectedID);
    const inFlow = flowSet && flowSet.has(e.from) && flowSet.has(e.to);
    const stroke = e.is_cycle ? cssVar("--danger") : (isSel || inFlow ? cssVar("--accent") : cssVar("--edge"));
    const marker = e.is_cycle ? "url(#arrow-cycle)" : (isSel || inFlow ? "url(#arrow-hi)" : "url(#arrow)");
    let opacity = e.transitive ? 0.25 : 0.72;
    if (focusSet && !isSel) opacity = 0.08;
    if (flowSet && !inFlow) opacity = 0.08;
    const p = svgEl("path", {
      d, fill:"none", stroke, "stroke-width": (isSel || inFlow || e.is_cycle) ? 2.2 : 1.4,
      "stroke-dasharray": e.is_cycle ? "6 3" : (e.transitive ? "3 3" : "none"),
      "marker-end": marker, opacity
    });
    p.appendChild(svgEl("title", null, e.from + " -> " + e.to + " (w=" + e.weight + ")"));
    edgeG.appendChild(p);
  });

  // Hidden Co-Change arcs on Health lens
  if (state.lens === "health") {
    (IR.co_changes || []).forEach(cc => {
      const a = nodeByID[cc.from], b = nodeByID[cc.to];
      if (!a || !b || a.id === b.id) return;
      const x1 = a.x + a.w/2, y1 = a.y + a.h/2, x2 = b.x + b.w/2, y2 = b.y + b.h/2;
      const mx = (x1+x2)/2 + 30, my = (y1+y2)/2 - 25;
      const p = svgEl("path", {
        d: "M " + x1 + " " + y1 + " Q " + mx + " " + my + " " + x2 + " " + y2,
        fill:"none", stroke:cssVar("--cochange"), "stroke-width":2, "stroke-dasharray":"5 4",
        "marker-end":"url(#arrow-co)", opacity:0.8
      });
      p.appendChild(svgEl("title", null, "Hidden Co-Change: " + cc.file_a + " <-> " + cc.file_b + " (lift " + cc.lift.toFixed(1) + "x)"));
      edgeG.appendChild(p);
    });
  }
  vp.appendChild(edgeG);

  // Nodes layer (pure SVG rect/text for zero canvas taint)
  const nodeG = svgEl("g");
  allNodes.forEach(n => {
    const matchSearch = !q || n.id.toLowerCase().includes(q) || (n.files || []).some(f => f.path.toLowerCase().includes(q));
    let opacity = 1;
    if (focusSet && !focusSet.has(n.id)) opacity = 0.22;
    if (flowSet && !flowSet.has(n.id)) opacity = 0.18;
    if (!matchSearch) opacity = 0.14;

    const g = svgEl("g", {transform:"translate(" + n.x + "," + n.y + ")", opacity, style:"cursor:pointer"});
    const isSelected = state.selectedID === n.id;
    const stroke = isSelected ? cssVar("--accent") : nodeStroke(n);
    g.appendChild(svgEl("rect", {
      width:n.w, height:n.h, rx:10, ry:10,
      fill:cssVar("--card"), stroke, "stroke-width": isSelected ? 2.8 : 1.8,
      "stroke-dasharray": n.diff_status === "hop2" ? "5 3" : "none"
    }));
    g.appendChild(svgEl("text", {x:12, y:24, fill:cssVar("--fg"), "font-size":"13", "font-weight":"600", "font-family":"ui-monospace,monospace"}, trunc(n.label, 22)));
    const sub = n.file_count + " files | " + n.total_loc + " LOC";
    g.appendChild(svgEl("text", {x:12, y:44, fill:cssVar("--muted"), "font-size":"11"}, sub));

    let tagTxt = "in:" + n.in_degree + " out:" + n.out_degree;
    if (state.lens === "health") tagTxt = "rework " + ((n.rework_rate || 0)*100).toFixed(0) + "%";
    else if (state.lens === "diff" && n.diff_status) tagTxt = n.diff_status.toUpperCase();
    else if (n.role === "composition_root") tagTxt = "ROOT";
    else if (n.role === "shared_foundation") tagTxt = "FOUNDATION";
    g.appendChild(svgEl("text", {x:12, y:62, fill:stroke, "font-size":"10.5", "font-weight":"600"}, tagTxt));

    if (n.kb_notes && n.kb_notes.length) {
      g.appendChild(svgEl("text", {x:n.w - 10, y:62, "text-anchor":"end", fill:cssVar("--accent"), "font-size":"10.5"}, "KB:" + n.kb_notes.length));
    }
    if (n.toxic_files && n.toxic_files.length) {
      g.appendChild(svgEl("text", {x:n.w - 10, y:24, "text-anchor":"end", fill:cssVar("--danger"), "font-size":"10.5", "font-weight":"700"}, ">800"));
    }

    g.addEventListener("click", ev => { ev.stopPropagation(); state.selectedID = (state.selectedID === n.id ? null : n.id); render(); });
    g.addEventListener("dblclick", ev => { ev.stopPropagation(); state.drillDomain = n.id; state.selectedID = n.id; render(); fitView(); });
    nodeG.appendChild(g);
  });
  vp.appendChild(nodeG);
}

function renderDrillDown(domainID){
  const dom = nodeByID[domainID];
  if (!dom) { state.drillDomain = null; renderOverview(); return; }
  clearEl(svg);
  drillBanner.style.display = "flex";
  drillTitle.textContent = domainID + " (" + (dom.files || []).length + " files)";

  const defs = svgEl("defs");
  const m = svgEl("marker", {id:"arrow-dd", viewBox:"0 0 10 10", refX:"9", refY:"5", markerWidth:"6", markerHeight:"6", orient:"auto-start-reverse"});
  m.appendChild(svgEl("path", {d:"M 0 1 L 10 5 L 0 9 z", fill:cssVar("--edge")}));
  defs.appendChild(m);
  svg.appendChild(defs);

  const vp = svgEl("g", {id:"viewport", transform:"translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")"});
  svg.appendChild(vp);

  const files = dom.files || [];
  const cols = Math.min(4, Math.max(1, Math.ceil(Math.sqrt(files.length))));
  const rows = Math.max(1, Math.ceil(files.length / cols));
  const cw = 210, ch = 68, gx = 28, gy = 26, pad = 36;
  state.contentW = Math.max(400, pad * 2 + cols * cw + (cols - 1) * gx);
  state.contentH = Math.max(300, pad * 2 + 30 + rows * ch + (rows - 1) * gy);
  const pos = Object.create(null);

  files.forEach((f, idx) => {
    const r = Math.floor(idx / cols), c = idx % cols;
    const x = pad + c * (cw + gx), y = pad + 30 + r * (ch + gy);
    pos[f.path] = {x, y, w:cw, h:ch};
  });

  // Internal file edges with directional arrows
  (dom.internal_edges || []).forEach(pair => {
    const a = pos[pair[0]], b = pos[pair[1]];
    if (!a || !b) return;
    vp.appendChild(svgEl("path", {
      d:"M " + (a.x+a.w/2) + " " + (a.y+a.h/2) + " L " + (b.x+b.w/2) + " " + (b.y+b.h/2),
      stroke:cssVar("--edge"), "stroke-width":1.4, "marker-end":"url(#arrow-dd)", opacity:0.65
    }));
  });

  files.forEach(f => {
    const p = pos[f.path];
    const g = svgEl("g", {transform:"translate(" + p.x + "," + p.y + ")"});
    const stroke = f.changed ? cssVar("--changed") : (f.oversized ? cssVar("--danger") : cssVar("--border"));
    g.appendChild(svgEl("rect", {width:p.w, height:p.h, rx:8, ry:8, fill:cssVar("--card"), stroke, "stroke-width":1.6}));
    const base = f.path.split("/").pop();
    g.appendChild(svgEl("text", {x:10, y:22, fill:cssVar("--fg"), "font-size":"12", "font-weight":"600", "font-family":"ui-monospace,monospace"}, trunc(base, 25)));
    g.appendChild(svgEl("text", {x:10, y:40, fill:cssVar("--muted"), "font-size":"11"}, f.lang + " | " + f.loc + " LOC | " + f.exports + " exports"));
    const extras = (f.routes || []).length + " routes, " + (f.tables || []).length + " tables";
    g.appendChild(svgEl("text", {x:10, y:56, fill:cssVar("--accent"), "font-size":"10.5"}, extras));
    g.appendChild(svgEl("title", null, f.path));
    vp.appendChild(g);
  });
}

function renderInspector(){
  clearEl(inspector);
  const n = state.selectedID ? nodeByID[state.selectedID] : null;
  if (!n) {
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Repository Overview"));
    const rows = [
      ["Domains", allNodes.length],
      ["Primary Edges", (IR.edges || []).length],
      ["Cycles (SCC)", (IR.cycles || []).length],
      ["Hidden Co-Changes", (IR.co_changes || []).length],
      ["Indexed Flows", (IR.flows || []).length]
    ];
    rows.forEach(([k, v]) => {
      const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); s.appendChild(r);
    });
    s.appendChild(el("p", "muted", "Click a domain to isolate & inspect. Double-click to drill down into files."));
    inspector.appendChild(s);
    return;
  }

  const head = el("div", "sec");
  head.appendChild(el("h3", null, "Domain Inspector"));
  head.appendChild(el("div", "mono", n.id));
  if (n.summary) head.appendChild(el("p", null, n.summary));
  if (n.owner) { const r = el("div", "kv"); r.appendChild(el("span", "muted", "Owner")); r.appendChild(el("span", "mono", n.owner)); head.appendChild(r); }
  [["Files", n.file_count], ["Total LOC", n.total_loc], ["Fan-In / Out", n.in_degree + " / " + n.out_degree], ["14d Rework", ((n.rework_rate || 0)*100).toFixed(1) + "%"]].forEach(([k, v]) => {
    const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); head.appendChild(r);
  });
  const btnRow = el("div"); btnRow.style.marginTop = "8px"; btnRow.style.display = "flex"; btnRow.style.gap = "6px";
  const cBtn = el("button", null, "Copy loup ctx");
  cBtn.addEventListener("click", () => { copyText("loup ctx " + n.id); cBtn.textContent = "Copied!"; setTimeout(() => { cBtn.textContent = "Copy loup ctx"; }, 1200); });
  const dBtn = el("button", null, "Drill Down");
  dBtn.addEventListener("click", () => { state.drillDomain = n.id; render(); fitView(); });
  btnRow.appendChild(cBtn); btnRow.appendChild(dBtn); head.appendChild(btnRow);
  inspector.appendChild(head);

  if (n.sig_deltas && n.sig_deltas.length) {
    const s = el("div", "sec"); s.appendChild(el("h3", null, "Signature Changes"));
    n.sig_deltas.forEach(d => s.appendChild(el("div", "item mono", d)));
    inspector.appendChild(s);
  }
  if (n.kb_notes && n.kb_notes.length) {
    const s = el("div", "sec"); s.appendChild(el("h3", null, "KB Notes"));
    n.kb_notes.forEach(k => {
      const it = el("div", "item");
      it.appendChild(el("strong", null, k.title));
      it.appendChild(el("div", "muted mono", k.file + " [" + k.status + "]"));
      if (k.summary) it.appendChild(el("div", null, k.summary));
      s.appendChild(it);
    });
    inspector.appendChild(s);
  }
  if (n.rules && n.rules.length) {
    const s = el("div", "sec"); s.appendChild(el("h3", null, "Active Rules"));
    n.rules.forEach(r => s.appendChild(el("span", "badge", r)));
    inspector.appendChild(s);
  }
  if (n.toxic_files && n.toxic_files.length) {
    const s = el("div", "sec"); s.appendChild(el("h3", null, "Oversized (>800 LOC)"));
    n.toxic_files.forEach(f => s.appendChild(el("div", "item mono", f)));
    inspector.appendChild(s);
  }
}

function render(){
  updateButtons();
  renderLegend();
  if (state.drillDomain) renderDrillDown(state.drillDomain);
  else renderOverview();
  renderInspector();
}

function applyTransform(){
  const vp = document.getElementById("viewport");
  if (vp) vp.setAttribute("transform", "translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")");
}

function zoomAt(factor, cx, cy){
  const next = Math.min(3, Math.max(0.2, state.scale * factor));
  const ratio = next / state.scale;
  state.tx = Math.round(cx - (cx - state.tx) * ratio);
  state.ty = Math.round(cy - (cy - state.ty) * ratio);
  state.scale = next;
  applyTransform();
}

function fitView(){
  const rect = stage.getBoundingClientRect();
  const w = Math.max(state.contentW || 800, 300), h = Math.max(state.contentH || 600, 300);
  const s = Math.min(1.15, Math.min((rect.width - 40) / w, (rect.height - 60) / h));
  state.scale = Math.max(0.25, s);
  state.tx = Math.round((rect.width - w * state.scale) / 2);
  state.ty = Math.round((rect.height - h * state.scale) / 2);
  applyTransform();
}

function utf8ToBase64(str){
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function serializeStandaloneSVG(){
  const clone = svg.cloneNode(true);
  const w = Math.max(state.contentW || 960, 400), h = Math.max(state.contentH || 640, 400);
  clone.setAttribute("viewBox", "0 0 " + w + " " + h);
  clone.setAttribute("width", String(w));
  clone.setAttribute("height", String(h));
  clone.setAttribute("font-family", "system-ui,-apple-system,Segoe UI,sans-serif");
  const bg = svgEl("rect", {width:w, height:h, fill:cssVar("--bg")});
  clone.insertBefore(bg, clone.firstChild);
  const vp = clone.querySelector("#viewport");
  if (vp) vp.setAttribute("transform", "translate(0,0) scale(1)");
  return new XMLSerializer().serializeToString(clone);
}

function triggerDownload(url, filename){
  const a = document.createElement("a"); a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
}

function downloadSVG(){
  const xml = serializeStandaloneSVG();
  triggerDownload("data:image/svg+xml;base64," + utf8ToBase64(xml), "loup-map.svg");
}

function downloadPNG(){
  try {
    const xml = serializeStandaloneSVG();
    const img = new Image();
    img.onload = () => {
      try {
        const c = document.createElement("canvas");
        c.width = img.width * 2; c.height = img.height * 2;
        const ctx = c.getContext("2d"); ctx.scale(2, 2); ctx.drawImage(img, 0, 0);
        triggerDownload(c.toDataURL("image/png"), "loup-map.png");
      } catch { downloadSVG(); }
    };
    img.onerror = () => downloadSVG();
    img.src = "data:image/svg+xml;base64," + utf8ToBase64(xml);
  } catch { downloadSVG(); }
}

// Pan & Zoom (preserves selection across drags!)
let dragging = false, didDrag = false, sx = 0, sy = 0, downX = 0, downY = 0;
stage.addEventListener("mousedown", ev => {
  dragging = true; didDrag = false;
  downX = ev.clientX; downY = ev.clientY;
  sx = ev.clientX - state.tx; sy = ev.clientY - state.ty;
  stage.classList.add("dragging");
});
window.addEventListener("mousemove", ev => {
  if (!dragging) return;
  if (Math.hypot(ev.clientX - downX, ev.clientY - downY) > 4) didDrag = true;
  state.tx = ev.clientX - sx; state.ty = ev.clientY - sy;
  applyTransform();
});
window.addEventListener("mouseup", () => { dragging = false; stage.classList.remove("dragging"); });
stage.addEventListener("wheel", ev => {
  ev.preventDefault();
  const rect = stage.getBoundingClientRect();
  zoomAt(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX - rect.left, ev.clientY - rect.top);
}, {passive:false});
svg.addEventListener("click", () => { if (!didDrag && state.selectedID) { state.selectedID = null; render(); } didDrag = false; });

// Wire controls
document.getElementById("lens-arch").addEventListener("click", () => { state.lens = "arch"; render(); });
document.getElementById("lens-diff").addEventListener("click", () => { state.lens = "diff"; render(); });
document.getElementById("lens-health").addEventListener("click", () => { state.lens = "health"; render(); });
document.getElementById("toggleTrans").addEventListener("click", () => { state.showTransitive = !state.showTransitive; render(); });
document.getElementById("btnBack").addEventListener("click", () => { state.drillDomain = null; render(); fitView(); });
document.getElementById("btnZoomIn").addEventListener("click", () => { const r = stage.getBoundingClientRect(); zoomAt(1.2, r.width/2, r.height/2); });
document.getElementById("btnZoomOut").addEventListener("click", () => { const r = stage.getBoundingClientRect(); zoomAt(1/1.2, r.width/2, r.height/2); });
document.getElementById("btnFit").addEventListener("click", fitView);
document.getElementById("btnSVG").addEventListener("click", downloadSVG);
document.getElementById("btnPNG").addEventListener("click", downloadPNG);
document.getElementById("btnTheme").addEventListener("click", () => {
  const root = document.documentElement;
  root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  render();
});
flowSelect.addEventListener("change", () => { state.flowID = flowSelect.value; render(); });
searchBox.addEventListener("input", () => { state.query = searchBox.value; render(); });
window.addEventListener("keydown", ev => {
  if (ev.key === "/" && document.activeElement !== searchBox) { ev.preventDefault(); searchBox.focus(); }
  if (ev.key === "Escape") { state.selectedID = null; state.drillDomain = null; searchBox.value = ""; state.query = ""; render(); fitView(); }
});

render();
fitView();
})();
</script>
</body>
</html>
`

// Loup Interactive Architecture Studio v3 (pure DOM APIs, zero external CDN).
const SVG_NS = "http://www.w3.org/2000/svg";
const IR = JSON.parse(document.getElementById("loup-ir").textContent);

const allNodes = [].concat(IR.composition_roots || [], IR.nodes || [], IR.shared_foundations || []);
const nodeByID = Object.create(null);
allNodes.forEach(n => { nodeByID[n.id] = n; });

const outAdj = Object.create(null);
const inAdj = Object.create(null);
(IR.all_edges || []).forEach(e => {
  if (!outAdj[e.from]) outAdj[e.from] = [];
  if (!inAdj[e.to]) inAdj[e.to] = [];
  outAdj[e.from].push(e.to);
  inAdj[e.to].push(e.from);
});

const state = {
  lens: IR.has_diff ? "diff" : "arch",
  healthView: "graph", // graph | treemap
  tmArea: "loc",       // loc | files
  tmColor: "hotspot",  // hotspot | rework | clones | bus_factor
  showTransitive: false,
  hideFoundations: false,
  minWeight: 1,
  diffOnly: false,
  focusDir: "all",     // all | up | down
  focusHops: 1,
  selectedID: null,
  pathTargetID: null,
  pathNodes: null,
  pathEdges: null,
  selectedEdge: null,
  selectedCoChange: null,
  selectedCycleIdx: -1,
  selectedFile: null,
  drillDomain: null,
  collapsedSubs: Object.create(null),
  flowID: "",
  flowStepIdx: -1,
  query: "",
  firstSearchMatch: null,
  paletteOpen: false,
  paletteIdx: 0,
  tx: 0, ty: 0, scale: 1,
  contentW: Math.max(IR.width || 800, 300),
  contentH: Math.max(IR.height || 600, 300)
};

let overviewCache = null;

const svg = document.getElementById("svg");
const stage = document.getElementById("stage");
const inspector = document.getElementById("inspector");
const legend = document.getElementById("legend");
const breadcrumbs = document.getElementById("breadcrumbs");
const flowSelect = document.getElementById("flowSelect");
const flowStepper = document.getElementById("flowStepper");
const treemapBar = document.getElementById("treemapBar");
const minimapWrap = document.getElementById("minimapWrap");
const minimapSvg = document.getElementById("minimap");
const searchBox = document.getElementById("searchBox");
const searchCount = document.getElementById("searchCount");
const appRoot = document.getElementById("app");
const hopSlider = document.getElementById("hopSlider");
const hopVal = document.getElementById("hopVal");
const paletteMask = document.getElementById("paletteMask");
const paletteInput = document.getElementById("paletteInput");
const paletteList = document.getElementById("paletteList");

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
function escToml(s){
  return String(s)
    .replace(/\\/g, "\\\\")
    .replace(/"/g, "\\\"")
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
}
function clearSelection(){
  state.selectedID = null;
  state.selectedEdge = null;
  state.selectedCoChange = null;
  state.selectedCycleIdx = -1;
  state.selectedFile = null;
  state.pathTargetID = null;
  state.pathNodes = null;
  state.pathEdges = null;
}

function panToPoint(cx, cy){
  const rect = stage.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;
  state.tx = Math.round(rect.width / 2 - cx * state.scale);
  state.ty = Math.round(rect.height / 2 - cy * state.scale);
  applyTransform();
}

function updateSearchMatchCount(matches, firstPt){
  state.firstSearchMatch = firstPt || null;
  if (!searchCount) return;
  const q = state.query.trim();
  if (!q) { searchCount.textContent = ""; return; }
  searchCount.textContent = matches + (matches === 1 ? " match" : " matches");
}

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

// Strict allowlisted IDE deep-link builder (returns null when --no-abs-paths or unsafe path).
function buildIDELink(relPath, line){
  if (!IR.repo_root || !relPath) return null;
  const cleanRel = String(relPath).replace(/\\/g, "/");
  if (/[\x00-\x1f]/.test(cleanRel) || cleanRel.split("/").includes("..")) return null;
  const cleanRoot = String(IR.repo_root).replace(/\\/g, "/").replace(/\/+$/, "");
  if (/[\x00-\x1f]/.test(cleanRoot)) return null;
  const full = cleanRoot + "/" + cleanRel.replace(/^\/+/, "");
  const encoded = full.split("/").map((seg, i) => (i === 0 && /^[A-Za-z]:$/.test(seg)) ? seg : encodeURIComponent(seg)).join("/");
  const pathPart = encoded.startsWith("/") ? encoded : "/" + encoded;
  const ln = Math.max(1, Number(line) || 1);
  const ide = IR.ide || "vscode";
  if (ide === "cursor") return "cursor://file" + pathPart + ":" + ln;
  if (ide === "zed") return "zed://file" + pathPart + ":" + ln;
  if (ide === "idea") return "idea://open?file=" + encodeURIComponent(full) + "&line=" + ln;
  return "vscode://file" + pathPart + ":" + ln;
}

// Converts orthogonal polyline waypoints into rounded 6px SVG path commands.
function buildRoundedOrthoPath(pts, radius){
  if (!pts || pts.length < 2) return "";
  if (pts.length === 2) return "M " + pts[0][0] + " " + pts[0][1] + " L " + pts[1][0] + " " + pts[1][1];
  const rMax = radius || 6;
  let d = "M " + pts[0][0] + " " + pts[0][1];
  for (let i = 1; i < pts.length - 1; i++) {
    const p0 = pts[i - 1], p1 = pts[i], p2 = pts[i + 1];
    const v1x = p1[0] - p0[0], v1y = p1[1] - p0[1];
    const v2x = p2[0] - p1[0], v2y = p2[1] - p1[1];
    const l1 = Math.hypot(v1x, v1y), l2 = Math.hypot(v2x, v2y);
    if (l1 < 1 || l2 < 1) {
      d += " L " + p1[0] + " " + p1[1];
      continue;
    }
    const r = Math.min(rMax, l1 * 0.45, l2 * 0.45);
    const sx = p1[0] - (v1x / l1) * r, sy = p1[1] - (v1y / l1) * r;
    const ex = p1[0] + (v2x / l2) * r, ey = p1[1] + (v2y / l2) * r;
    d += " L " + sx.toFixed(1) + " " + sy.toFixed(1) + " Q " + p1[0].toFixed(1) + " " + p1[1].toFixed(1) + " " + ex.toFixed(1) + " " + ey.toFixed(1);
  }
  const last = pts[pts.length - 1];
  d += " L " + last[0] + " " + last[1];
  return d;
}

// Computes exact midpoint [x, y] along a polyline in pure JS math (zero DOM layout thrash, safe on hidden SVG paths).
function polylineMidpoint(pts){
  if (!pts || !pts.length) return null;
  if (pts.length === 1) return [pts[0][0], pts[0][1]];
  let total = 0;
  const lens = [];
  for (let i = 1; i < pts.length; i++) {
    const l = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
    lens.push(l);
    total += l;
  }
  if (total <= 1e-6) return [pts[0][0], pts[0][1]];
  let target = total / 2;
  for (let i = 0; i < lens.length; i++) {
    if (target <= lens[i] || i === lens.length - 1) {
      const frac = lens[i] > 1e-6 ? target / lens[i] : 0;
      return [
        pts[i][0] + (pts[i + 1][0] - pts[i][0]) * frac,
        pts[i][1] + (pts[i + 1][1] - pts[i][1]) * frac
      ];
    }
    target -= lens[i];
  }
  return [pts[0][0], pts[0][1]];
}

function edgeStrokeWidth(weight, highlighted){
  const base = Math.min(2.8, 1.3 + Math.log2(Math.max(1, weight || 1)) * 0.42);
  return highlighted ? Math.max(2.3, base + 0.6) : base;
}

function activeFlowObj(){
  if (!state.flowID) return null;
  return (IR.flows || []).find(x => x.id === state.flowID) || null;
}

function computeFocusSet(){
  if (!state.selectedID || !nodeByID[state.selectedID]) return null;
  const maxHops = Math.max(1, Math.min(3, state.focusHops || 1));
  const distDown = Object.create(null);
  const distUp = Object.create(null);
  const visited = new Set([state.selectedID]);
  if (state.focusDir === "all" || state.focusDir === "down") {
    distDown[state.selectedID] = 0;
    let frontier = [state.selectedID];
    for (let hop = 0; hop < maxHops && frontier.length; hop++) {
      const next = [];
      frontier.forEach(u => {
        (outAdj[u] || []).forEach(v => {
          if (distDown[v] === undefined) {
            distDown[v] = hop + 1;
            visited.add(v);
            next.push(v);
          }
        });
      });
      frontier = next;
    }
  }
  if (state.focusDir === "all" || state.focusDir === "up") {
    distUp[state.selectedID] = 0;
    let frontier = [state.selectedID];
    for (let hop = 0; hop < maxHops && frontier.length; hop++) {
      const next = [];
      frontier.forEach(u => {
        (inAdj[u] || []).forEach(v => {
          if (distUp[v] === undefined) {
            distUp[v] = hop + 1;
            visited.add(v);
            next.push(v);
          }
        });
      });
      frontier = next;
    }
  }
  return {nodes: visited, distDown, distUp};
}

function findShortestDomainPath(fromID, toID){
  if (!fromID || !toID || fromID === toID) return null;
  const prev = Object.create(null);
  const vis = new Set([fromID]);
  const q = [fromID];
  let qi = 0;
  while (qi < q.length) {
    const u = q[qi++];
    if (u === toID) break;
    (outAdj[u] || []).forEach(v => {
      if (!vis.has(v)) { vis.add(v); prev[v] = u; q.push(v); }
    });
  }
  if (!vis.has(toID)) return null;
  const path = [];
  let cur = toID;
  while (cur) { path.push(cur); cur = prev[cur]; }
  path.reverse();
  return path;
}

function nodeStroke(n){
  if (state.lens === "diff") {
    if (n.diff_status === "changed") return cssVar("--changed");
    if (n.diff_status === "hop1") return cssVar("--hop1");
    if (n.diff_status === "hop2") return cssVar("--hop2");
  }
  if (state.lens === "health") {
    if ((n.hotspot_score || 0) >= 20 || (n.rework_rate || 0) >= 0.30 || (n.max_complexity || 0) >= 25 || (n.clone_count || 0) >= 3 || n.bus_factor === 1) return cssVar("--danger");
    if ((n.hotspot_score || 0) >= 8 || (n.rework_rate || 0) >= 0.15 || (n.max_complexity || 0) >= 15 || (n.clone_count || 0) >= 1 || n.bus_factor === 2) return cssVar("--changed");
    return cssVar("--ok");
  }
  if (n.in_cycle) return cssVar("--danger");
  if (n.role === "composition_root") return cssVar("--root");
  if (n.role === "shared_foundation") return cssVar("--found");
  return cssVar("--border");
}

function syncURLHash(){
  const parts = ["lens=" + encodeURIComponent(state.lens)];
  if (state.selectedID) parts.push("node=" + encodeURIComponent(state.selectedID));
  if (state.drillDomain) parts.push("drill=" + encodeURIComponent(state.drillDomain));
  if (state.focusDir !== "all") parts.push("focus=" + encodeURIComponent(state.focusDir));
  if (state.focusHops !== 1) parts.push("hops=" + state.focusHops);
  if (state.flowID) parts.push("flow=" + encodeURIComponent(state.flowID));
  if (state.hideFoundations) parts.push("nf=1");
  if ((state.minWeight || 1) > 1) parts.push("mw=" + state.minWeight);
  if (state.diffOnly) parts.push("do=1");
  const next = "#" + parts.join("&");
  try { if (window.location.hash !== next) history.replaceState(null, "", next); } catch {}
}

function restoreFromHash(){
  state.lens = IR.has_diff ? "diff" : "arch";
  state.selectedID = null;
  state.drillDomain = null;
  state.selectedFile = null;
  state.selectedEdge = null;
  state.selectedCoChange = null;
  state.selectedCycleIdx = -1;
  state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null;
  state.focusDir = "all";
  state.focusHops = 1;
  state.flowID = "";
  state.flowStepIdx = -1;
  state.hideFoundations = false;
  state.minWeight = 1;
  state.diffOnly = false;
  overviewCache = null;
  const raw = (window.location.hash || "").replace(/^#/, "");
  if (!raw) return;
  if (raw === "metrics") { state.lens = "metrics"; return; }
  raw.split("&").forEach(kv => {
    const eq = kv.indexOf("=");
    if (eq < 0) return;
    let k, v;
    try {
      k = decodeURIComponent(kv.slice(0, eq));
      v = decodeURIComponent(kv.slice(eq + 1));
    } catch { return; }
    if (k === "lens" && ["arch","diff","health","metrics"].includes(v)) state.lens = v;
    if (k === "node" && nodeByID[v]) state.selectedID = v;
    if (k === "drill" && nodeByID[v]) state.drillDomain = v;
    if (k === "focus" && ["all","up","down"].includes(v)) state.focusDir = v;
    if (k === "hops") state.focusHops = Math.max(1, Math.min(3, parseInt(v, 10) || 1));
    if (k === "flow" && (IR.flows || []).some(f => f.id === v)) { state.flowID = v; state.flowStepIdx = 0; }
    if (k === "nf") state.hideFoundations = (v === "1" || v === "true");
    if (k === "mw") { const mw = parseInt(v, 10) || 1; state.minWeight = [1, 2, 5].includes(mw) ? mw : 1; }
    if (k === "do") state.diffOnly = (v === "1" || v === "true") && !!IR.has_diff;
  });
}

function enterDrillDown(domainID){
  if (!nodeByID[domainID]) return;
  state.drillDomain = domainID;
  state.selectedID = domainID;
  state.selectedFile = null;
  state.selectedEdge = null;
  state.selectedCoChange = null;
  overviewCache = null;
  render();
  fitView();
}

function renderBreadcrumbs(){
  clearEl(breadcrumbs);
  const root = el("span", state.drillDomain ? "crumb" : "crumb-cur", IR.repo_name || "Repo");
  if (state.drillDomain) {
    root.addEventListener("click", () => {
      state.drillDomain = null; state.selectedFile = null; overviewCache = null; render(); fitView();
    });
  }
  breadcrumbs.appendChild(root);
  if (state.drillDomain) {
    breadcrumbs.appendChild(el("span", "sep", " > "));
    const dEl = el("span", state.selectedFile ? "crumb mono" : "crumb-cur mono", state.drillDomain);
    if (state.selectedFile) {
      dEl.addEventListener("click", () => { state.selectedFile = null; render(); });
    }
    breadcrumbs.appendChild(dEl);
    const dd = nodeByID[state.drillDomain];
    if (dd && dd.truncated_files > 0) {
      breadcrumbs.appendChild(el("span", "muted", " (top " + (dd.files || []).length + " of " + dd.file_count + " by centrality)"));
    }
  } else if (state.selectedID) {
    breadcrumbs.appendChild(el("span", "sep", " > "));
    breadcrumbs.appendChild(el("span", "crumb-cur mono", state.selectedID));
  }
  if (state.selectedFile) {
    breadcrumbs.appendChild(el("span", "sep", " > "));
    breadcrumbs.appendChild(el("span", "crumb-cur mono", state.selectedFile.split("/").pop()));
  }
}

function updateControls(){
  ["arch","diff","health","metrics"].forEach(l => {
    document.getElementById("lens-" + l).classList.toggle("active", state.lens === l);
  });
  ["all","up","down"].forEach(d => {
    document.getElementById("focus-" + d).classList.toggle("active", state.focusDir === d);
  });
  hopSlider.value = String(state.focusHops);
  hopVal.textContent = state.focusHops + "h";
  document.getElementById("toggleTrans").textContent = "Transitive: " + (state.showTransitive ? "On" : "Off");
  document.getElementById("toggleFoundations").classList.toggle("active", state.hideFoundations);
  document.getElementById("minWeight").value = String(state.minWeight || 1);
  const diffOnlyBtn = document.getElementById("toggleDiffOnly");
  diffOnlyBtn.style.display = IR.has_diff ? "" : "none";
  diffOnlyBtn.classList.toggle("active", state.diffOnly);
  flowSelect.value = state.flowID;
  treemapBar.style.display = (state.lens === "health" && !state.drillDomain) ? "flex" : "none";
  document.getElementById("hv-graph").classList.toggle("active", state.healthView === "graph");
  document.getElementById("hv-treemap").classList.toggle("active", state.healthView === "treemap");
  renderBreadcrumbs();
  renderFlowStepper();
}

function renderFlowStepper(){
  const f = activeFlowObj();
  if (!f || !f.steps || !f.steps.length || state.lens === "metrics" || state.drillDomain) {
    flowStepper.style.display = "none";
    return;
  }
  flowStepper.style.display = "flex";
  clearEl(flowStepper);
  const prevBtn = el("button", "ghost", "Prev");
  const nextBtn = el("button", "ghost", "Next");
  const idx = state.flowStepIdx;
  const lblText = idx >= 0 && idx < f.steps.length
    ? "Step " + f.steps[idx].step + "/" + f.steps.length + ": " + f.steps[idx].label
    : f.label + " (" + f.steps.length + " steps)";
  prevBtn.addEventListener("click", () => {
    state.flowStepIdx = idx <= 0 ? f.steps.length - 1 : idx - 1;
    focusFlowStep(f.steps[state.flowStepIdx]);
    render();
  });
  nextBtn.addEventListener("click", () => {
    state.flowStepIdx = (idx + 1) % f.steps.length;
    focusFlowStep(f.steps[state.flowStepIdx]);
    render();
  });
  flowStepper.appendChild(prevBtn);
  flowStepper.appendChild(el("span", "mono", lblText));
  flowStepper.appendChild(nextBtn);
}

function focusFlowStep(step){
  if (!step) return;
  const a = nodeByID[step.from], b = nodeByID[step.to];
  if (!a || !b) return;
  const rect = stage.getBoundingClientRect();
  const cx = (a.x + a.w / 2 + b.x + b.w / 2) / 2;
  const cy = (a.y + a.h / 2 + b.y + b.h / 2) / 2;
  state.tx = Math.round(rect.width / 2 - cx * state.scale);
  state.ty = Math.round(rect.height / 2 - cy * state.scale);
  applyTransform();
}

function renderLegend(){
  clearEl(legend);
  const items = state.lens === "diff"
    ? [["--changed","Changed"],["--hop1","1-Hop Blast"],["--hop2","2-Hop Blast"],["--ok","+NEW Edge"],["--danger","-REMOVED Edge"]]
    : state.lens === "health"
    ? [["--ok","Low Risk"],["--changed","Watch (CC>=15 / rw>=15% / Clones)"],["--danger","Hotspot (Churn\u00d7CC / rw>=30% / Bus=1)"],["--cochange","Hidden Co-Change"]]
    : [["--root","Composition Root"],["--found","Shared Foundation"],["--danger","Cycle (SCC)"],["--accent","Selected / Path / Flow"]];
  items.forEach(([v, lbl]) => {
    const sp = el("span");
    const d = el("span", "dot"); d.style.background = cssVar(v);
    sp.appendChild(d); sp.appendChild(document.createTextNode(lbl));
    legend.appendChild(sp);
  });
  if (state.lens === "health" && !IR.has_git_metrics) {
    legend.appendChild(el("span", "muted", "Git history not cached — run: loup map --refresh-metrics"));
  } else if (state.lens === "health" && IR.metrics_cached_from) {
    legend.appendChild(el("span", "muted", "Git metrics: " + IR.metrics_cached_from + " (run loup map --refresh-metrics)"));
  }
  if (IR.degraded_notice) {
    legend.appendChild(el("span", "muted", IR.degraded_notice));
  } else if (IR.symbol_edges_trimmed) {
    legend.appendChild(el("span", "muted", "Symbol edges trimmed for size budget"));
  }
}

function render(){
  updateControls();
  syncURLHash();
  const mp = document.getElementById("metricsPanel");
  const isMetrics = state.lens === "metrics";
  if (appRoot) appRoot.classList.toggle("metrics-full", isMetrics);
  if (isMetrics) {
    svg.style.display = "none";
    legend.style.display = "none";
    minimapWrap.style.display = "none";
    mp.style.display = "block";
    updateSearchMatchCount(0, null);
    renderMetricsPanel();
    renderInspector();
    return;
  }
  mp.style.display = "none";
  svg.style.display = "block";
  legend.style.display = "flex";
  renderLegend();
  if (state.drillDomain) renderDrillDown(state.drillDomain);
  else if (state.lens === "health" && state.healthView === "treemap") renderTreemap();
  else updateOverviewStyles();
  renderInspector();
}

function applyTransform(){
  const vp = document.getElementById("viewport");
  if (vp) vp.setAttribute("transform", "translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")");
  renderMinimap();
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
  const st = svgEl("style", null, ".node-dim{opacity:.16}.edge-dim{opacity:.07}.edge-hi{opacity:.98}");
  clone.insertBefore(st, clone.firstChild);
  clone.insertBefore(svgEl("rect", {width:w, height:h, fill:cssVar("--bg")}), clone.firstChild);
  const vp = clone.querySelector("#viewport");
  if (vp) vp.setAttribute("transform", "translate(0,0) scale(1)");
  return new XMLSerializer().serializeToString(clone);
}
function triggerDownload(url, filename){
  const a = document.createElement("a"); a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
}
function downloadSVG(){ triggerDownload("data:image/svg+xml;base64," + utf8ToBase64(serializeStandaloneSVG()), "loup-map.svg"); }
function exportMermaidText(){
  const escMmd = s => String(s || "").replace(/[\r\n]+/g, " ").replace(/"/g, "#quot;").replace(/\[/g, "&#91;").replace(/\]/g, "&#93;");
  const lines = ["flowchart TD"];
  const idMap = Object.create(null);
  let nextID = 1;
  const reg = lbl => {
    if (idMap[lbl]) return idMap[lbl];
    const id = "n" + (nextID++);
    idMap[lbl] = id;
    lines.push("    " + id + "[\"" + escMmd(lbl) + "\"]");
    return id;
  };
  if (state.drillDomain && nodeByID[state.drillDomain]) {
    const dom = nodeByID[state.drillDomain];
    (dom.files || []).forEach(f => reg(f.path));
    (dom.internal_edges || []).forEach(([u, v]) => {
      if (idMap[u] && idMap[v]) lines.push("    " + idMap[u] + " --> " + idMap[v]);
    });
    return lines.join("\n") + "\n";
  }
  const hidden = (overviewCache && overviewCache.hiddenByFilter) || Object.create(null);
  const visNodes = allNodes.filter(n => !hidden[n.id]);
  visNodes.forEach(n => reg(n.id));
  const minW = Math.max(1, state.minWeight || 1);
  const srcEdges = state.showTransitive ? (IR.all_edges || []) : (IR.edges || []);
  srcEdges.forEach(e => {
    if (hidden[e.from] || hidden[e.to]) return;
    if ((e.weight || 1) < minW && !e.is_cycle) return;
    const u = idMap[e.from], v = idMap[e.to];
    if (!u || !v) return;
    lines.push(e.is_cycle ? ("    " + u + " -.->|cycle| " + v) : ("    " + u + " --> " + v));
  });
  return lines.join("\n") + "\n";
}
function downloadPNG(){
  try {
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
    img.src = "data:image/svg+xml;base64," + utf8ToBase64(serializeStandaloneSVG());
  } catch { downloadSVG(); }
}

// Pan, Zoom & Minimap click-to-pan
let dragging = false, didDrag = false, sx = 0, sy = 0, downX = 0, downY = 0;
stage.addEventListener("mousedown", ev => {
  if (ev.target.closest("#minimapWrap") || ev.target.closest("#treemapBar") || ev.target.closest("#flowStepper")) return;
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
svg.addEventListener("click", () => {
  if (!didDrag && (state.selectedID || state.selectedEdge || state.selectedFile || state.selectedCoChange || state.pathTargetID || state.selectedCycleIdx >= 0)) {
    if (state.drillDomain) state.selectedFile = null;
    else clearSelection();
    render();
  }
  didDrag = false;
});
minimapWrap.addEventListener("click", ev => {
  const mr = minimapWrap.getBoundingClientRect();
  const sr = stage.getBoundingClientRect();
  const gx = ((ev.clientX - mr.left) / mr.width) * state.contentW;
  const gy = ((ev.clientY - mr.top) / mr.height) * state.contentH;
  state.tx = Math.round(sr.width / 2 - gx * state.scale);
  state.ty = Math.round(sr.height / 2 - gy * state.scale);
  applyTransform();
});

// Wire toolbar & keyboard shortcuts
["arch","diff","health","metrics"].forEach(l => {
  document.getElementById("lens-" + l).addEventListener("click", () => {
    state.lens = l;
    if (l === "metrics") {
      state.drillDomain = null;
      clearSelection();
      overviewCache = null;
    }
    render();
    if (l !== "metrics") fitView();
  });
});
["all","up","down"].forEach(d => {
  document.getElementById("focus-" + d).addEventListener("click", () => { state.focusDir = d; render(); });
});
hopSlider.addEventListener("input", () => { state.focusHops = parseInt(hopSlider.value, 10) || 1; render(); });
document.getElementById("hv-graph").addEventListener("click", () => { state.healthView = "graph"; overviewCache = null; render(); fitView(); });
document.getElementById("hv-treemap").addEventListener("click", () => { state.healthView = "treemap"; render(); fitView(); });
document.getElementById("tmArea").addEventListener("change", ev => { state.tmArea = ev.target.value; render(); });
document.getElementById("tmColor").addEventListener("change", ev => { state.tmColor = ev.target.value; render(); });
function pruneHiddenSelection(){
  const isHidden = id => {
    const n = id ? nodeByID[id] : null;
    if (!n) return false;
    return (state.hideFoundations && n.role === "shared_foundation") || (state.diffOnly && IR.has_diff && !n.diff_status);
  };
  if (state.selectedID && isHidden(state.selectedID)) clearSelection();
  if (state.pathTargetID && isHidden(state.pathTargetID)) { state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null; }
  if (state.selectedEdge && (isHidden(state.selectedEdge.from) || isHidden(state.selectedEdge.to))) state.selectedEdge = null;
  if (state.selectedCoChange && (isHidden(state.selectedCoChange.from) || isHidden(state.selectedCoChange.to))) state.selectedCoChange = null;
}
document.getElementById("toggleTrans").addEventListener("click", () => { state.showTransitive = !state.showTransitive; render(); });
document.getElementById("toggleFoundations").addEventListener("click", () => { state.hideFoundations = !state.hideFoundations; pruneHiddenSelection(); render(); });
document.getElementById("minWeight").addEventListener("change", ev => { state.minWeight = Math.max(1, parseInt(ev.target.value, 10) || 1); render(); });
document.getElementById("toggleDiffOnly").addEventListener("click", () => { state.diffOnly = !state.diffOnly; pruneHiddenSelection(); render(); });
document.getElementById("btnPalette").addEventListener("click", openPalette);
document.getElementById("btnZoomIn").addEventListener("click", () => { const r = stage.getBoundingClientRect(); zoomAt(1.2, r.width / 2, r.height / 2); });
document.getElementById("btnZoomOut").addEventListener("click", () => { const r = stage.getBoundingClientRect(); zoomAt(1 / 1.2, r.width / 2, r.height / 2); });
document.getElementById("btnFit").addEventListener("click", fitView);
document.getElementById("btnMermaid").addEventListener("click", ev => {
  const mmd = exportMermaidText();
  if (ev.shiftKey) {
    triggerDownload("data:text/plain;charset=utf-8;base64," + utf8ToBase64(mmd), "loup-map.mmd");
    return;
  }
  copyText(mmd);
  const b = document.getElementById("btnMermaid");
  b.textContent = "Copied!";
  setTimeout(() => { b.textContent = "Mermaid"; }, 1200);
});
document.getElementById("btnSVG").addEventListener("click", downloadSVG);
document.getElementById("btnPNG").addEventListener("click", downloadPNG);
document.getElementById("btnTheme").addEventListener("click", () => {
  const root = document.documentElement;
  root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  overviewCache = null;
  render();
});
flowSelect.addEventListener("change", () => { state.flowID = flowSelect.value; state.flowStepIdx = state.flowID ? 0 : -1; render(); });
searchBox.addEventListener("input", () => { state.query = searchBox.value; render(); });
searchBox.addEventListener("keydown", ev => {
  if (ev.key === "Enter" && state.firstSearchMatch) {
    ev.preventDefault();
    panToPoint(state.firstSearchMatch[0], state.firstSearchMatch[1]);
  }
});
paletteMask.addEventListener("click", ev => { if (ev.target === paletteMask) closePalette(); });
paletteInput.addEventListener("input", () => { state.paletteIdx = 0; renderPaletteList(); });
paletteInput.addEventListener("keydown", ev => {
  if (ev.key === "ArrowDown") { ev.preventDefault(); state.paletteIdx = Math.min(paletteItems.length - 1, state.paletteIdx + 1); renderPaletteList(); }
  else if (ev.key === "ArrowUp") { ev.preventDefault(); state.paletteIdx = Math.max(0, state.paletteIdx - 1); renderPaletteList(); }
  else if (ev.key === "Enter" && paletteItems[state.paletteIdx]) { ev.preventDefault(); const it = paletteItems[state.paletteIdx]; closePalette(); it.run(); }
  else if (ev.key === "Escape") { ev.preventDefault(); closePalette(); }
});
window.addEventListener("hashchange", () => { restoreFromHash(); render(); });
window.addEventListener("keydown", ev => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); openPalette(); return; }
  if (ev.key === "/" && document.activeElement !== searchBox && document.activeElement !== paletteInput) { ev.preventDefault(); openPalette(); return; }
  if (ev.key === "Escape") {
    if (state.paletteOpen) { closePalette(); return; }
    if (state.pathTargetID) { state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null; render(); return; }
    if (state.selectedEdge || state.selectedCoChange || state.selectedCycleIdx >= 0) { state.selectedEdge = null; state.selectedCoChange = null; state.selectedCycleIdx = -1; render(); return; }
    if (state.selectedFile) { state.selectedFile = null; render(); return; }
    if (state.drillDomain) { state.drillDomain = null; overviewCache = null; render(); fitView(); return; }
    if (state.selectedID) { state.selectedID = null; render(); return; }
    if (state.flowID || state.query) { state.flowID = ""; state.flowStepIdx = -1; searchBox.value = ""; state.query = ""; render(); }
  }
});

restoreFromHash();
render();
fitView();

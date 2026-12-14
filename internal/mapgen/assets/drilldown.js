// Drill-Down v2 (orthogonal channel routing + External Ghost Boundary Chips) & Minimap.
function renderDrillDown(domainID){
  const dom = nodeByID[domainID];
  if (!dom) { state.drillDomain = null; state.selectedFile = null; overviewCache = null; render(); return; }
  clearEl(svg);
  overviewCache = null;

  const defs = svgEl("defs");
  [["arrow-dd", cssVar("--edge")], ["arrow-dd-hi", cssVar("--accent")]].forEach(([id, col]) => {
    const m = svgEl("marker", {id, viewBox:"0 0 10 10", refX:"10", refY:"5", markerWidth:"6", markerHeight:"6", orient:"auto-start-reverse"});
    m.appendChild(svgEl("path", {d:"M 0 1 L 10 5 L 0 9 z", fill:col}));
    defs.appendChild(m);
  });
  svg.appendChild(defs);

  const vp = svgEl("g", {id:"viewport", transform:"translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")"});
  svg.appendChild(vp);

  const files = dom.files || [];
  const fileSet = new Set(files.map(f => f.path));
  const intEdges = (dom.internal_edges || []).filter(p => fileSet.has(p[0]) && fileSet.has(p[1]) && p[0] !== p[1]);

  const extIn = Array.from(new Set((inAdj[domainID] || []).filter(d => d !== domainID && nodeByID[d]))).sort().slice(0, 8);
  const extOut = Array.from(new Set((outAdj[domainID] || []).filter(d => d !== domainID && nodeByID[d]))).sort().slice(0, 8);

  const inDeg = Object.create(null), adj = Object.create(null);
  files.forEach(f => { inDeg[f.path] = 0; adj[f.path] = []; });
  intEdges.forEach(([u, v]) => { adj[u].push(v); inDeg[v]++; });
  const rank = Object.create(null), q = [];
  files.forEach(f => { if (inDeg[f.path] === 0) { rank[f.path] = 0; q.push(f.path); } });
  let qi = 0;
  while (qi < q.length) {
    const u = q[qi++];
    (adj[u] || []).forEach(v => {
      rank[v] = Math.max(rank[v] || 0, (rank[u] || 0) + 1);
      if (--inDeg[v] === 0) q.push(v);
    });
  }
  let maxRank = 0;
  Object.keys(rank).forEach(k => { if (rank[k] > maxRank) maxRank = rank[k]; });
  files.forEach(f => { if (rank[f.path] === undefined) rank[f.path] = maxRank + 1; });

  const buckets = [];
  files.forEach(f => { const r = rank[f.path] || 0; while (buckets.length <= r) buckets.push([]); buckets[r].push(f); });
  const rows = [];
  buckets.forEach(b => { for (let i = 0; i < b.length; i += 4) rows.push(b.slice(i, i + 4)); });

  const cw = 220, ch = 74, gx = 32, gy = 54, pad = 36;
  const topChipBand = extIn.length ? 52 : 0;
  const botChipBand = extOut.length ? 58 : 0;
  let widest = 1;
  rows.forEach(r => { if (r.length > widest) widest = r.length; });
  const maxChips = Math.max(extIn.length, extOut.length);
  const chipBandW = maxChips > 0 ? pad * 2 + maxChips * 148 + (maxChips - 1) * 10 : 0;
  const contentW = Math.max(520, chipBandW, pad * 2 + widest * cw + (widest - 1) * gx);
  const contentH = Math.max(360, pad * 2 + topChipBand + botChipBand + rows.length * ch + Math.max(0, rows.length - 1) * gy);
  state.contentW = contentW;
  state.contentH = contentH;

  function renderChipRow(list, yPos, prefix){
    if (!list.length) return;
    const chipW = 148, chipH = 26, gap = 10;
    const rowW = list.length * chipW + (list.length - 1) * gap;
    let cx = Math.max(pad, (contentW - rowW) / 2);
    list.forEach(extID => {
      const cg = svgEl("g", {transform:"translate(" + Math.round(cx) + "," + Math.round(yPos) + ")", style:"cursor:pointer"});
      cg.appendChild(svgEl("rect", {width:chipW, height:chipH, rx:13, fill:cssVar("--panel"), stroke:cssVar("--accent"), "stroke-dasharray":"4 3", "stroke-width":1.2}));
      cg.appendChild(svgEl("text", {x:chipW / 2, y:17, "text-anchor":"middle", fill:cssVar("--accent"), "font-size":"10.5", "font-family":"ui-monospace,monospace"}, trunc(prefix + extID, 20)));
      cg.appendChild(svgEl("title", null, "External boundary domain " + extID + " — click to jump"));
      cg.addEventListener("click", ev => { ev.stopPropagation(); enterDrillDown(extID); });
      vp.appendChild(cg);
      cx += chipW + gap;
    });
  }
  renderChipRow(extIn, pad, "\u2193 ");
  renderChipRow(extOut, contentH - pad - 28, "\u2191 ");

  const pos = Object.create(null);
  rows.forEach((row, ri) => {
    const rowW = row.length * cw + Math.max(0, row.length - 1) * gx;
    const startX = (contentW - rowW) / 2;
    const y = pad + topChipBand + ri * (ch + gy);
    row.forEach((f, ci) => { pos[f.path] = {x: Math.round(startX + ci * (cw + gx)), y: Math.round(y), w: cw, h: ch}; });
  });

  const selFile = state.selectedFile;
  const edgeG = svgEl("g");
  intEdges.forEach((pair, idx) => {
    const a = pos[pair[0]], b = pos[pair[1]];
    if (!a || !b) return;
    const isHi = selFile && (pair[0] === selFile || pair[1] === selFile);
    const fx = Math.round(a.x + a.w / 2), tx = Math.round(b.x + b.w / 2);
    const trackOff = ((idx % 4) - 1.5) * 8;
    let pts;
    if (a.y === b.y) {
      const yBus = a.y + a.h + 18 + (idx % 3) * 8;
      pts = [[fx, a.y + a.h], [fx, yBus], [tx, yBus], [tx, b.y + b.h]];
    } else if (a.y < b.y) {
      const midY = Math.round((a.y + a.h + b.y) / 2 + trackOff);
      pts = [[fx, a.y + a.h], [fx, midY], [tx, midY], [tx, b.y]];
    } else {
      const midY = Math.round((a.y + b.y + b.h) / 2 + trackOff);
      pts = [[fx, a.y], [fx, midY], [tx, midY], [tx, b.y + b.h]];
    }
    const p = svgEl("path", {
      d: buildRoundedOrthoPath(pts, 6), fill: "none",
      stroke: isHi ? cssVar("--accent") : cssVar("--edge"),
      "stroke-width": isHi ? 2.1 : 1.4,
      "marker-end": isHi ? "url(#arrow-dd-hi)" : "url(#arrow-dd)",
      opacity: selFile ? (isHi ? 0.96 : 0.16) : 0.75
    });
    p.appendChild(svgEl("title", null, pair[0] + " -> " + pair[1]));
    edgeG.appendChild(p);
  });

  const nodeG = svgEl("g");
  files.forEach(f => {
    const p = pos[f.path];
    const isSel = selFile === f.path;
    const g = svgEl("g", {transform:"translate(" + p.x + "," + p.y + ")", class:"node-g"});
    const stroke = isSel ? cssVar("--accent") : (f.changed ? cssVar("--changed") : (f.oversized || (f.code_health || 10) < 5 ? cssVar("--danger") : cssVar("--border")));
    g.appendChild(svgEl("rect", {width:p.w, height:p.h, rx:8, ry:8, fill:cssVar("--card"), stroke, "stroke-width": isSel ? 2.6 : 1.6}));
    g.appendChild(svgEl("text", {x:10, y:22, fill:cssVar("--fg"), "font-size":"12", "font-weight":"600", "font-family":"ui-monospace,monospace"}, trunc(f.path.split("/").pop(), 22)));
    const hVal = f.code_health !== undefined ? f.code_health.toFixed(1) : "10.0";
    const hCol = (f.code_health || 10) < 5 ? cssVar("--danger") : ((f.code_health || 10) < 8 ? cssVar("--changed") : cssVar("--ok"));
    g.appendChild(svgEl("text", {x:p.w - 8, y:22, "text-anchor":"end", fill:hCol, "font-size":"10", "font-weight":"700"}, "H:" + hVal));
    g.appendChild(svgEl("text", {x:10, y:41, fill:cssVar("--muted"), "font-size":"11"}, f.lang + " | " + f.loc + " LOC | " + f.exports + " exp"));
    const extras = ((f.routes || []).length ? (f.routes.length + " routes ") : "") + ((f.tables || []).length ? (f.tables.length + " tables ") : "") + "deps:" + (f.dependents || 0);
    g.appendChild(svgEl("text", {x:10, y:58, fill:cssVar("--accent"), "font-size":"10.5"}, extras.trim()));
    g.appendChild(svgEl("title", null, f.path));
    g.addEventListener("click", ev => { ev.stopPropagation(); state.selectedFile = (state.selectedFile === f.path ? null : f.path); render(); });
    nodeG.appendChild(g);
  });
  vp.appendChild(edgeG);
  vp.appendChild(nodeG);
  renderMinimap();
}

function renderMinimap(){
  if (state.lens === "metrics" || (state.lens === "health" && state.healthView === "treemap" && !state.drillDomain)) {
    minimapWrap.style.display = "none";
    return;
  }
  minimapWrap.style.display = "block";
  clearEl(minimapSvg);
  const w = Math.max(state.contentW || 800, 300), h = Math.max(state.contentH || 600, 300);
  minimapSvg.setAttribute("viewBox", "0 0 " + w + " " + h);
  if (!state.drillDomain) {
    const hidden = (overviewCache && overviewCache.hiddenBySub) || {};
    allNodes.forEach(n => {
      if (hidden[n.id]) return;
      minimapSvg.appendChild(svgEl("rect", {
        x: n.x, y: n.y, width: n.w, height: n.h, rx: 4,
        fill: state.selectedID === n.id ? cssVar("--accent") : nodeStroke(n), opacity: 0.72
      }));
    });
  } else {
    minimapSvg.appendChild(svgEl("rect", {x: 20, y: 20, width: w - 40, height: h - 40, rx: 8, fill: cssVar("--border"), opacity: 0.4}));
  }
  const rect = stage.getBoundingClientRect();
  if (rect.width > 0 && rect.height > 0 && state.scale > 0) {
    const vx = -state.tx / state.scale, vy = -state.ty / state.scale;
    const vw = rect.width / state.scale, vh = rect.height / state.scale;
    minimapSvg.appendChild(svgEl("rect", {
      x: vx, y: vy, width: vw, height: vh,
      fill: "rgba(56,189,248,.12)", stroke: cssVar("--accent"), "stroke-width": Math.max(3, w / 90)
    }));
  }
}

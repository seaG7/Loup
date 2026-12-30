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

  const extInCnt = Object.create(null);
  (dom.ext_in_edges || []).forEach(([extID]) => { extInCnt[extID] = (extInCnt[extID] || 0) + 1; });
  const extOutCnt = Object.create(null);
  (dom.ext_out_edges || []).forEach(([, extID]) => { extOutCnt[extID] = (extOutCnt[extID] || 0) + 1; });
  const extIn = Array.from(new Set((inAdj[domainID] || []).filter(d => d !== domainID && nodeByID[d])))
    .sort((a, b) => (extInCnt[b] || 0) - (extInCnt[a] || 0) || a.localeCompare(b)).slice(0, 8);
  const extOut = Array.from(new Set((outAdj[domainID] || []).filter(d => d !== domainID && nodeByID[d])))
    .sort((a, b) => (extOutCnt[b] || 0) - (extOutCnt[a] || 0) || a.localeCompare(b)).slice(0, 8);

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
  // Sugiyama 4-pass barycenter ordering across file ranks before wrapping to minimize edge crossings in Drill-Down!
  const parMap = Object.create(null);
  files.forEach(f => { parMap[f.path] = []; });
  intEdges.forEach(([u, v]) => { if (parMap[v]) parMap[v].push(u); });
  const orderBucketBy = (bIdx, nbrMap, refBucket) => {
    const refPos = Object.create(null);
    refBucket.forEach((f, i) => { refPos[f.path] = i; });
    const score = Object.create(null);
    buckets[bIdx].forEach((f, i) => {
      let sum = 0, cnt = 0;
      (nbrMap[f.path] || []).forEach(nb => {
        if (refPos[nb] !== undefined) { sum += refPos[nb]; cnt++; }
      });
      score[f.path] = cnt > 0 ? sum / cnt : i;
    });
    buckets[bIdx].sort((a, b) => (score[a.path] - score[b.path]) || a.path.localeCompare(b.path));
  };
  for (let pass = 0; pass < 4; pass++) {
    for (let r = 1; r < buckets.length; r++) orderBucketBy(r, parMap, buckets[r - 1]);
    for (let r = buckets.length - 2; r >= 0; r--) orderBucketBy(r, adj, buckets[r + 1]);
  }
  const rows = [];
  buckets.forEach(b => { for (let i = 0; i < b.length; i += 4) rows.push(b.slice(i, i + 4)); });

  const rowOfFile = Object.create(null);
  rows.forEach((row, ri) => row.forEach(f => { rowOfFile[f.path] = ri; }));
  const sameRowEdges = Object.create(null);
  let maxSameRow = 0;
  intEdges.forEach(([u, v]) => {
    if (rowOfFile[u] !== undefined && rowOfFile[u] === rowOfFile[v]) {
      const k = rowOfFile[u];
      sameRowEdges[k] = (sameRowEdges[k] || 0) + 1;
      if (sameRowEdges[k] > maxSameRow) maxSameRow = sameRowEdges[k];
    }
  });
  const cw = 220, ch = 74, gx = 32, gy = Math.max(54, Math.min(110, 34 + maxSameRow * 8)), pad = 36;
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

  const chipPosIn = Object.create(null);
  const chipPosOut = Object.create(null);
  function renderChipRow(list, yPos, prefix, store){
    if (!list.length) return;
    const chipW = 148, chipH = 26, gap = 10;
    const rowW = list.length * chipW + (list.length - 1) * gap;
    let cx = Math.max(pad, (contentW - rowW) / 2);
    list.forEach(extID => {
      const rx = Math.round(cx), ry = Math.round(yPos);
      store[extID] = {x: rx, y: ry, w: chipW, h: chipH};
      const cg = svgEl("g", {transform:"translate(" + rx + "," + ry + ")", style:"cursor:pointer"});
      cg.appendChild(svgEl("rect", {width:chipW, height:chipH, rx:13, fill:cssVar("--panel"), stroke:cssVar("--accent"), "stroke-dasharray":"4 3", "stroke-width":1.2}));
      cg.appendChild(svgEl("text", {x:chipW / 2, y:17, "text-anchor":"middle", fill:cssVar("--accent"), "font-size":"10.5", "font-family":"ui-monospace,monospace"}, trunc(prefix + extID, 20)));
      cg.appendChild(svgEl("title", null, "External boundary domain " + extID + " — click to jump"));
      cg.addEventListener("click", ev => { ev.stopPropagation(); enterDrillDown(extID); });
      vp.appendChild(cg);
      cx += chipW + gap;
    });
  }
  renderChipRow(extIn, pad, "\u2193 ", chipPosIn);
  renderChipRow(extOut, contentH - pad - 28, "\u2191 ", chipPosOut);

  const pos = Object.create(null);
  rows.forEach((row, ri) => {
    const rowW = row.length * cw + Math.max(0, row.length - 1) * gx;
    const startX = (contentW - rowW) / 2;
    const y = pad + topChipBand + ri * (ch + gy);
    row.forEach((f, ci) => { pos[f.path] = {x: Math.round(startX + ci * (cw + gx)), y: Math.round(y), w: cw, h: ch, row: ri}; });
  });

  const selFile = state.selectedFile;
  const edgeG = svgEl("g");

  // External Ghost Boundary Edges (real connections from/to External Ghost Chips!)
  (dom.ext_in_edges || []).forEach(([extID, localPath]) => {
    const c = chipPosIn[extID], b = pos[localPath];
    if (!c || !b) return;
    const isHi = selFile === localPath;
    const fx = Math.round(c.x + c.w / 2), fy = c.y + c.h;
    const tx = Math.round(b.x + b.w / 2), ty = b.y;
    const midY = Math.round(fy + Math.min(20, (ty - fy) * 0.35));
    const p = svgEl("path", {
      d: buildRoundedOrthoPath([[fx, fy], [fx, midY], [tx, midY], [tx, ty]], 6),
      fill: "none", stroke: isHi ? cssVar("--accent") : cssVar("--edge"),
      "stroke-width": isHi ? 1.9 : 1.1, "stroke-dasharray": "4 3",
      "marker-end": isHi ? "url(#arrow-dd-hi)" : "url(#arrow-dd)",
      opacity: selFile ? (isHi ? 0.92 : 0.08) : 0.32
    });
    p.appendChild(svgEl("title", null, extID + " -> " + localPath));
    edgeG.appendChild(p);
  });
  (dom.ext_out_edges || []).forEach(([localPath, extID]) => {
    const a = pos[localPath], c = chipPosOut[extID];
    if (!a || !c) return;
    const isHi = selFile === localPath;
    const fx = Math.round(a.x + a.w / 2), fy = a.y + a.h;
    const tx = Math.round(c.x + c.w / 2), ty = c.y;
    const midY = Math.round(ty - Math.min(20, (ty - fy) * 0.35));
    const p = svgEl("path", {
      d: buildRoundedOrthoPath([[fx, fy], [fx, midY], [tx, midY], [tx, ty]], 6),
      fill: "none", stroke: isHi ? cssVar("--accent") : cssVar("--edge"),
      "stroke-width": isHi ? 1.9 : 1.1, "stroke-dasharray": "4 3",
      "marker-end": isHi ? "url(#arrow-dd-hi)" : "url(#arrow-dd)",
      opacity: selFile ? (isHi ? 0.92 : 0.08) : 0.32
    });
    p.appendChild(svgEl("title", null, localPath + " -> " + extID));
    edgeG.appendChild(p);
  });

  // Left-Edge Channel Assignment for intra-domain edges (zero overlapping horizontal trunks!)
  const chanBuckets = Object.create(null);
  const ddItems = [];
  intEdges.forEach((pair, idx) => {
    const a = pos[pair[0]], b = pos[pair[1]];
    if (!a || !b) return;
    const fx = Math.round(a.x + a.w / 2), tx = Math.round(b.x + b.w / 2);
    const key = a.y === b.y ? ("same:" + a.row) : (a.y < b.y ? ("dn:" + a.row + ":" + b.row) : ("up:" + b.row + ":" + a.row));
    if (!chanBuckets[key]) chanBuckets[key] = [];
    const rec = {idx, pair, a, b, fx, tx, key, x1: Math.min(fx, tx), x2: Math.max(fx, tx), track: 0};
    chanBuckets[key].push(rec);
    ddItems.push(rec);
  });
  Object.keys(chanBuckets).forEach(k => {
    const list = chanBuckets[k].sort((u, v) => u.x1 - v.x1 || u.x2 - v.x2);
    const ends = [];
    list.forEach(it => {
      let t = ends.findIndex(e => it.x1 >= e + 10);
      if (t < 0) { t = ends.length; ends.push(it.x2); }
      else ends[t] = it.x2;
      it.track = t;
    });
    chanBuckets[k].tracks = ends.length;
  });

  ddItems.forEach(it => {
    const {pair, a, b, fx, tx, key, track} = it;
    const isHi = selFile && (pair[0] === selFile || pair[1] === selFile);
    const nTracks = Math.max(1, chanBuckets[key].tracks || 1);
    let pts;
    if (a.y === b.y) {
      const maxBus = a.y + a.h + gy - 12;
      const yBus = Math.min(maxBus, a.y + a.h + 12 + track * 7);
      pts = [[fx, a.y + a.h], [fx, yBus], [tx, yBus], [tx, b.y + b.h]];
    } else if (Math.abs(a.row - b.row) > 1) {
      const goLeft = (fx + tx) / 2 < contentW / 2;
      const sideX = goLeft ? Math.max(8, pad - 10 - (it.idx % 4) * 6) : Math.min(contentW - 8, contentW - pad + 10 + (it.idx % 4) * 6);
      const fy = a.y < b.y ? a.y + a.h : a.y;
      const ty = a.y < b.y ? b.y : b.y + b.h;
      const exitY = a.y < b.y ? fy + 10 + (track % 4) * 7 : fy - 10 - (track % 4) * 7;
      const enterY = a.y < b.y ? ty - 10 - (track % 4) * 7 : ty + 10 + (track % 4) * 7;
      pts = [[fx, fy], [fx, exitY], [sideX, exitY], [sideX, enterY], [tx, enterY], [tx, ty]];
    } else if (a.y < b.y) {
      const span = Math.max(8, (b.y - 10) - (a.y + a.h + 10));
      const midY = Math.round(a.y + a.h + 10 + span * ((track + 1) / (nTracks + 1)));
      pts = Math.abs(fx - tx) <= 4 ? [[fx, a.y + a.h], [tx, b.y]] : [[fx, a.y + a.h], [fx, midY], [tx, midY], [tx, b.y]];
    } else {
      const span = Math.max(8, (a.y - 10) - (b.y + b.h + 10));
      const midY = Math.round(b.y + b.h + 10 + span * ((track + 1) / (nTracks + 1)));
      pts = Math.abs(fx - tx) <= 4 ? [[fx, a.y], [tx, b.y + b.h]] : [[fx, a.y], [fx, midY], [tx, midY], [tx, b.y + b.h]];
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
  const q = state.query.trim().toLowerCase();
  let matchCnt = 0;
  let firstMatchPt = null;
  files.forEach(f => {
    const p = pos[f.path];
    const isSel = selFile === f.path;
    const matchSearch = !q || f.path.toLowerCase().includes(q) || (f.top_symbols || []).some(s => s.toLowerCase().includes(q));
    if (q && matchSearch) {
      matchCnt++;
      if (!firstMatchPt) firstMatchPt = [p.x + p.w / 2, p.y + p.h / 2];
    }
    const g = svgEl("g", {transform:"translate(" + p.x + "," + p.y + ")", class: "node-g" + ((!matchSearch && !isSel) ? " node-dim" : "")});
    const stroke = isSel ? cssVar("--accent") : (f.changed ? cssVar("--changed") : ((f.hotspot_score || 0) >= 20 || (f.complexity || 0) >= 25 ? cssVar("--danger") : cssVar("--border")));
    g.appendChild(svgEl("rect", {width:p.w, height:p.h, rx:8, ry:8, fill:cssVar("--card"), stroke, "stroke-width": isSel ? 2.6 : 1.6}));
    const showCC = (f.complexity || 0) >= 10;
    g.appendChild(svgEl("text", {x:10, y:22, fill:cssVar("--fg"), "font-size":"12", "font-weight":"600", "font-family":"ui-monospace,monospace"}, trunc(f.path.split("/").pop(), showCC ? 17 : 22)));
    if (showCC) {
      const ccCol = (f.complexity || 0) >= 25 ? cssVar("--danger") : cssVar("--changed");
      g.appendChild(svgEl("text", {x:p.w - 8, y:22, "text-anchor":"end", fill:ccCol, "font-size":"10", "font-weight":"700"}, "CC:" + f.complexity));
    }
    g.appendChild(svgEl("text", {x:10, y:41, fill:cssVar("--muted"), "font-size":"11"}, f.lang + " | " + f.loc + " LOC | " + f.exports + " exp"));
    const extras = ((f.routes || []).length ? (f.routes.length + " routes ") : "") + ((f.tables || []).length ? (f.tables.length + " tables ") : "") + "deps:" + (f.dependents || 0);
    g.appendChild(svgEl("text", {x:10, y:58, fill:cssVar("--accent"), "font-size":"10.5"}, extras.trim()));
    g.appendChild(svgEl("title", null, f.path));
    g.addEventListener("click", ev => { ev.stopPropagation(); state.selectedFile = (state.selectedFile === f.path ? null : f.path); render(); });
    nodeG.appendChild(g);
  });
  vp.appendChild(edgeG);
  vp.appendChild(nodeG);
  updateSearchMatchCount(matchCnt, firstMatchPt);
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
    const filtered = (overviewCache && overviewCache.hiddenByFilter) || {};
    allNodes.forEach(n => {
      if (hidden[n.id] || filtered[n.id]) return;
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

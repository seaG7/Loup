// Pure-JS Squarified SVG Treemap for Health & Hotspots lens (pure DOM APIs, zero CDN).
function squarifyLayout(items, x, y, w, h){
  const total = items.reduce((s, it) => s + it.val, 0);
  if (!items.length || total <= 0 || w <= 0 || h <= 0) return [];
  const area = w * h;
  const scaled = items.slice().sort((a, b) => b.val - a.val).map(it => ({
    node: it.node,
    area: (it.val / total) * area
  }));
  const rects = [];
  function worst(row, side){
    if (!row.length || side <= 0) return Infinity;
    let sum = 0, mx = 0, mn = Infinity;
    for (let i = 0; i < row.length; i++) {
      const a = row[i].area;
      sum += a;
      if (a > mx) mx = a;
      if (a < mn) mn = a;
    }
    const s2 = side * side;
    return Math.max((s2 * mx) / (sum * sum), (sum * sum) / (s2 * Math.max(mn, 1e-6)));
  }
  let rx = x, ry = y, rw = w, rh = h;
  let idx = 0;
  while (idx < scaled.length) {
    const shortSide = Math.min(rw, rh);
    const row = [scaled[idx++]];
    while (idx < scaled.length) {
      const cand = row.concat([scaled[idx]]);
      if (worst(cand, shortSide) <= worst(row, shortSide)) {
        row.push(scaled[idx++]);
      } else {
        break;
      }
    }
    const rowSum = row.reduce((s, it) => s + it.area, 0);
    if (rw >= rh) {
      const colW = rh > 0 ? rowSum / rh : 0;
      let cy = ry;
      for (let i = 0; i < row.length; i++) {
        const ch = colW > 0 ? row[i].area / colW : 0;
        rects.push({node: row[i].node, x: rx, y: cy, w: colW, h: ch});
        cy += ch;
      }
      rx += colW; rw = Math.max(0, rw - colW);
    } else {
      const rowH = rw > 0 ? rowSum / rw : 0;
      let cx = rx;
      for (let i = 0; i < row.length; i++) {
        const cw = rowH > 0 ? row[i].area / rowH : 0;
        rects.push({node: row[i].node, x: cx, y: ry, w: cw, h: rowH});
        cx += cw;
      }
      ry += rowH; rh = Math.max(0, rh - rowH);
    }
  }
  return rects;
}

function treemapTileColor(n, colorMode){
  if (colorMode === "rework") {
    const r = n.rework_rate || 0;
    if (r >= 0.30) return cssVar("--danger");
    if (r >= 0.15) return cssVar("--changed");
    return cssVar("--ok");
  }
  if (colorMode === "complexity") {
    const c = n.max_complexity || 0;
    if (c >= 25) return cssVar("--danger");
    if (c >= 15) return cssVar("--changed");
    return cssVar("--ok");
  }
  if (colorMode === "bus_factor") {
    const bf = n.bus_factor || 0;
    if (bf === 1) return cssVar("--danger");
    if (bf === 2) return cssVar("--changed");
    if (bf >= 3) return cssVar("--ok");
    return cssVar("--hop2");
  }
  // Default: CodeHealth (1.0 .. 10.0)
  const h = n.code_health !== undefined ? n.code_health : 10;
  if (h < 5.0 || (n.toxic_files && n.toxic_files.length)) return cssVar("--danger");
  if (h < 8.0) return cssVar("--changed");
  return cssVar("--ok");
}

function renderTreemap(){
  clearEl(svg);
  overviewCache = null;
  const rect = stage.getBoundingClientRect();
  const cw = Math.max(760, Math.round(rect.width - 48));
  const ch = Math.max(460, Math.round(rect.height - 86));
  state.contentW = cw + 40;
  state.contentH = ch + 70;

  const defs = svgEl("defs");
  const mCo = svgEl("marker", {id:"arrow-tm-co", viewBox:"0 0 10 10", refX:"10", refY:"5", markerWidth:"6", markerHeight:"6", orient:"auto-start-reverse"});
  mCo.appendChild(svgEl("path", {d:"M 0 1 L 10 5 L 0 9 z", fill:cssVar("--cochange")}));
  defs.appendChild(mCo);
  svg.appendChild(defs);

  const vp = svgEl("g", {id:"viewport", transform:"translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")"});
  svg.appendChild(vp);

  const areaMode = state.tmArea || "loc";
  const colorMode = state.tmColor || "health";
  const items = allNodes.map(n => ({
    node: n,
    val: Math.max(1, areaMode === "files" ? (n.file_count || 1) : (n.total_loc || 10))
  }));
  const tiles = squarifyLayout(items, 20, 52, cw, ch);
  const tileCenter = Object.create(null);

  tiles.forEach(t => {
    const n = t.node;
    tileCenter[n.id] = {x: t.x + t.w / 2, y: t.y + t.h / 2};
    const isSel = state.selectedID === n.id;
    const fillCol = treemapTileColor(n, colorMode);
    const g = svgEl("g", {class:"node-g"});
    const pad = 3;
    const rw = Math.max(4, t.w - pad * 2);
    const rh = Math.max(4, t.h - pad * 2);
    g.appendChild(svgEl("rect", {
      x: t.x + pad, y: t.y + pad, width: rw, height: rh, rx: 6, ry: 6,
      fill: cssVar("--card"), stroke: isSel ? cssVar("--accent") : fillCol,
      "stroke-width": isSel ? 3 : 2
    }));
    g.appendChild(svgEl("rect", {
      x: t.x + pad, y: t.y + pad, width: rw, height: Math.min(rh, 7), rx: 3, ry: 3,
      fill: fillCol, opacity: 0.85
    }));
    if (rw >= 72 && rh >= 32) {
      const maxChars = Math.max(6, Math.floor((rw - 14) / 7));
      g.appendChild(svgEl("text", {
        x: t.x + pad + 8, y: t.y + pad + 24, fill: cssVar("--fg"),
        "font-size": "12", "font-weight": "600", "font-family": "ui-monospace,monospace"
      }, trunc(n.label, maxChars)));
    }
    if (rw >= 90 && rh >= 52) {
      let metricTxt = "health " + (n.code_health !== undefined ? n.code_health.toFixed(1) : "10.0");
      if (colorMode === "rework") metricTxt = "rework " + Math.round((n.rework_rate || 0) * 100) + "%";
      else if (colorMode === "complexity") metricTxt = "max CC " + (n.max_complexity || 0);
      else if (colorMode === "bus_factor") metricTxt = "bus " + (n.bus_factor || "n/a");
      g.appendChild(svgEl("text", {
        x: t.x + pad + 8, y: t.y + pad + 42, fill: cssVar("--muted"), "font-size": "10.5"
      }, n.total_loc + " LOC | " + metricTxt));
    }
    g.appendChild(svgEl("title", null, n.id + " (" + n.file_count + " files, " + n.total_loc + " LOC, health " + (n.code_health || 10) + ")"));
    g.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedEdge = null;
      state.selectedCoChange = null;
      state.selectedID = (state.selectedID === n.id ? null : n.id);
      render();
    });
    g.addEventListener("dblclick", ev => {
      ev.stopPropagation();
      enterDrillDown(n.id);
    });
    vp.appendChild(g);
  });

  // Clickable Hidden Co-Change arcs overlaid on treemap
  (IR.co_changes || []).forEach(cc => {
    const a = tileCenter[cc.from], b = tileCenter[cc.to];
    if (!a || !b || cc.from === cc.to) return;
    const mx = (a.x + b.x) / 2 + 28, my = (a.y + b.y) / 2 - 26;
    const d = "M " + a.x.toFixed(1) + " " + a.y.toFixed(1) + " Q " + mx.toFixed(1) + " " + my.toFixed(1) + " " + b.x.toFixed(1) + " " + b.y.toFixed(1);
    const isSelCC = state.selectedCoChange && state.selectedCoChange.file_a === cc.file_a && state.selectedCoChange.file_b === cc.file_b;
    const p = svgEl("path", {
      d, fill: "none", stroke: cssVar("--cochange"),
      "stroke-width": isSelCC ? 3.2 : 2, "stroke-dasharray": "5 4",
      "marker-end": "url(#arrow-tm-co)", opacity: isSelCC ? 1 : 0.82
    });
    p.appendChild(svgEl("title", null, "Hidden Co-Change: " + cc.file_a + " <-> " + cc.file_b + " (lift " + cc.lift.toFixed(1) + "x) — click to generate co_change_guard"));
    vp.appendChild(p);
    const hit = svgEl("path", {d, fill:"none", stroke:"transparent", "stroke-width":14, style:"cursor:pointer"});
    hit.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedID = null;
      state.selectedEdge = null;
      state.selectedCoChange = cc;
      render();
    });
    vp.appendChild(hit);
  });
  renderMinimap();
}

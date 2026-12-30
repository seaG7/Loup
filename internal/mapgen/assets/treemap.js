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
  if (colorMode === "clones") {
    const cl = n.clone_count || 0;
    if (cl >= 3) return cssVar("--danger");
    if (cl >= 1) return cssVar("--changed");
    return cssVar("--ok");
  }
  if (colorMode === "bus_factor") {
    const bf = n.bus_factor || 0;
    if (bf === 1) return cssVar("--danger");
    if (bf === 2) return cssVar("--changed");
    if (bf >= 3) return cssVar("--ok");
    return cssVar("--hop2");
  }
  // Default: Hotspot (Churn90d x CC), falling back to objective MaxComplexity when git metrics not refreshed
  const hs = n.hotspot_score || 0;
  if (hs >= 20 || (n.max_complexity || 0) >= 25) return cssVar("--danger");
  if (hs >= 8 || (n.max_complexity || 0) >= 15) return cssVar("--changed");
  return cssVar("--ok");
}

function treemapFileColor(f, dom, colorMode){
  if (colorMode === "rework" || colorMode === "bus_factor" || colorMode === "clones") {
    return treemapTileColor(dom, colorMode);
  }
  const hs = f.hotspot_score || 0;
  const c = f.complexity || 0;
  if (hs >= 20 || c >= 25) return cssVar("--danger");
  if (hs >= 8 || c >= 15) return cssVar("--changed");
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
  const colorMode = state.tmColor || "hotspot";
  const visNodes = allNodes.filter(n => !(state.hideFoundations && n.role === "shared_foundation") && !(state.diffOnly && IR.has_diff && !n.diff_status));
  const items = visNodes.map(n => ({
    node: n,
    val: Math.max(1, areaMode === "files" ? (n.file_count || 1) : (n.total_loc || 10))
  }));
  const tiles = squarifyLayout(items, 20, 52, cw, ch);
  const tileCenter = Object.create(null);
  const coArcEls = [];
  const q = state.query.trim().toLowerCase();
  let matchCnt = 0;
  let firstMatchPt = null;

  function setHoverDomain(domID){
    coArcEls.forEach(item => {
      const show = (state.selectedCoChange && state.selectedCoChange.file_a === item.cc.file_a && state.selectedCoChange.file_b === item.cc.file_b)
        || (state.selectedID && (item.cc.from === state.selectedID || item.cc.to === state.selectedID))
        || (domID && (item.cc.from === domID || item.cc.to === domID));
      item.g.style.display = show ? "" : "none";
    });
  }

  tiles.forEach(t => {
    const n = t.node;
    tileCenter[n.id] = {x: t.x + t.w / 2, y: t.y + t.h / 2};
    const isSel = state.selectedID === n.id;
    const matchSearch = !q || n.id.toLowerCase().includes(q) || (n.files || []).some(f => f.path.toLowerCase().includes(q) || (f.top_symbols || []).some(s => s.toLowerCase().includes(q)));
    if (q && matchSearch) {
      matchCnt++;
      if (!firstMatchPt) firstMatchPt = [t.x + t.w / 2, t.y + t.h / 2];
    }
    const fillCol = treemapTileColor(n, colorMode);
    const g = svgEl("g", {class:"node-g" + ((!matchSearch && !isSel) ? " node-dim" : "")});
    const pad = 3;
    const rw = Math.max(4, t.w - pad * 2);
    const rh = Math.max(4, t.h - pad * 2);
    const ox = t.x + pad, oy = t.y + pad;

    g.appendChild(svgEl("rect", {
      x: ox, y: oy, width: rw, height: rh, rx: 6, ry: 6,
      fill: cssVar("--panel"), stroke: isSel ? cssVar("--accent") : fillCol,
      "stroke-width": isSel ? 2.8 : 1.8
    }));
    const hdrH = Math.min(rh, 22);
    g.appendChild(svgEl("rect", {
      x: ox, y: oy, width: rw, height: Math.min(rh, 5), rx: 3, ry: 3,
      fill: fillCol, opacity: 0.9
    }));
    if (rw >= 64 && rh >= 22) {
      const maxChars = Math.max(6, Math.floor((rw - 14) / 6.8));
      g.appendChild(svgEl("text", {
        x: ox + 7, y: oy + 17, fill: cssVar("--fg"),
        "font-size": "11", "font-weight": "700", "font-family": "ui-monospace,monospace"
      }, trunc(n.label, maxChars)));
    }

    // 2-Level Nested CodeCity File Sub-Tiles inside each Domain tile!
    const files = n.files || [];
    const innerX = ox + 4, innerY = oy + hdrH + 2;
    const innerW = rw - 8, innerH = rh - hdrH - 6;
    if (files.length > 0 && innerW >= 46 && innerH >= 28) {
      const fItems = files.map(f => ({node: f, val: Math.max(10, f.loc || 10)}));
      const subTiles = squarifyLayout(fItems, innerX, innerY, innerW, innerH);
      subTiles.forEach(st => {
        const f = st.node;
        const sw = Math.max(2, st.w - 2), sh = Math.max(2, st.h - 2);
        const fCol = treemapFileColor(f, n, colorMode);
        const isSelF = state.selectedFile === f.path;
        const fg = svgEl("g", {style:"cursor:pointer"});
        fg.appendChild(svgEl("rect", {
          x: st.x + 1, y: st.y + 1, width: sw, height: sh, rx: 3, ry: 3,
          fill: fCol, "fill-opacity": isSelF ? 0.45 : 0.24,
          stroke: isSelF ? cssVar("--accent") : fCol, "stroke-width": isSelF ? 1.8 : 0.9
        }));
        if (sw >= 54 && sh >= 18) {
          const fname = f.path.split("/").pop();
          fg.appendChild(svgEl("text", {
            x: st.x + 5, y: st.y + 13, fill: cssVar("--fg"),
            "font-size": "9.5", "font-family": "ui-monospace,monospace"
          }, trunc(fname, Math.max(4, Math.floor((sw - 8) / 5.8)))));
        }
        fg.appendChild(svgEl("title", null, f.path + " | " + f.loc + " LOC | hotspot " + (f.hotspot_score || 0).toFixed(1) + " | churn90d " + (f.churn_90d || 0) + " | CC " + (f.complexity || 0)));
        fg.addEventListener("click", ev => {
          ev.stopPropagation();
          state.selectedEdge = null;
          state.selectedCoChange = null;
          state.selectedID = n.id;
          state.selectedFile = (state.selectedFile === f.path ? null : f.path);
          render();
        });
        g.appendChild(fg);
      });
    } else if (rw >= 90 && rh >= 48) {
      let metricTxt = "hot " + (n.hotspot_score || 0).toFixed(1) + " | CC " + (n.max_complexity || 0);
      if (colorMode === "rework") metricTxt = "rework " + Math.round((n.rework_rate || 0) * 100) + "%";
      else if (colorMode === "clones") metricTxt = "clones " + (n.clone_count || 0);
      else if (colorMode === "bus_factor") metricTxt = "bus " + (n.bus_factor || "n/a");
      g.appendChild(svgEl("text", {
        x: ox + 7, y: oy + 36, fill: cssVar("--muted"), "font-size": "10"
      }, n.total_loc + " LOC | " + metricTxt));
    }

    g.appendChild(svgEl("title", null, n.id + " (" + n.file_count + " files, " + n.total_loc + " LOC, hotspot " + (n.hotspot_score || 0).toFixed(1) + ", clones " + (n.clone_count || 0) + ")"));
    g.addEventListener("mouseenter", () => setHoverDomain(n.id));
    g.addEventListener("mouseleave", () => setHoverDomain(null));
    g.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedEdge = null;
      state.selectedCoChange = null;
      state.selectedFile = null;
      state.selectedID = (state.selectedID === n.id ? null : n.id);
      render();
    });
    g.addEventListener("dblclick", ev => {
      ev.stopPropagation();
      enterDrillDown(n.id);
    });
    vp.appendChild(g);
  });

  // Co-change arcs appear cleanly on hover or selection (never cluttering treemap labels by default!)
  (IR.co_changes || []).forEach(cc => {
    const a = tileCenter[cc.from], b = tileCenter[cc.to];
    if (!a || !b || cc.from === cc.to) return;
    const mx = (a.x + b.x) / 2 + 28, my = (a.y + b.y) / 2 - 26;
    const d = "M " + a.x.toFixed(1) + " " + a.y.toFixed(1) + " Q " + mx.toFixed(1) + " " + my.toFixed(1) + " " + b.x.toFixed(1) + " " + b.y.toFixed(1);
    const isSelCC = state.selectedCoChange && state.selectedCoChange.file_a === cc.file_a && state.selectedCoChange.file_b === cc.file_b;
    const ag = svgEl("g");
    const p = svgEl("path", {
      d, fill: "none", stroke: cssVar("--cochange"),
      "stroke-width": isSelCC ? 3.2 : 2, "stroke-dasharray": "5 4",
      "marker-end": "url(#arrow-tm-co)", opacity: isSelCC ? 1 : 0.88
    });
    p.appendChild(svgEl("title", null, "Hidden Co-Change: " + cc.file_a + " <-> " + cc.file_b + " (lift " + cc.lift.toFixed(1) + "x) — click to generate co_change_guard"));
    ag.appendChild(p);
    const hit = svgEl("path", {d, fill:"none", stroke:"transparent", "stroke-width":14, style:"cursor:pointer"});
    hit.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedID = null;
      state.selectedEdge = null;
      state.selectedCoChange = cc;
      render();
    });
    ag.appendChild(hit);
    vp.appendChild(ag);
    coArcEls.push({cc, g: ag});
  });
  setHoverDomain(null);
  updateSearchMatchCount(matchCnt, firstMatchPt);
  renderMinimap();
}

// Persistent Overview SVG DOM builder & in-place class/attribute updater.
function buildOverviewDOM(){
  clearEl(svg);
  state.contentW = Math.max(IR.width || 800, 300);
  state.contentH = Math.max(IR.height || 600, 300);

  const defs = svgEl("defs");
  const filter = svgEl("filter", {id:"card-shadow", x:"-8%", y:"-8%", width:"116%", height:"120%"});
  filter.appendChild(svgEl("feDropShadow", {dx:"0", dy:"2", stdDeviation:"2.5", "flood-opacity":"0.22"}));
  defs.appendChild(filter);
  const markers = [
    ["arrow", cssVar("--edge")], ["arrow-cycle", cssVar("--danger")],
    ["arrow-hi", cssVar("--accent")], ["arrow-co", cssVar("--cochange")],
    ["arrow-add", cssVar("--ok")], ["arrow-rem", cssVar("--danger")]
  ];
  const markerPaths = {};
  markers.forEach(([id, col]) => {
    const m = svgEl("marker", {id, viewBox:"0 0 10 10", refX:"10", refY:"5", markerWidth:"6", markerHeight:"6", orient:"auto-start-reverse"});
    const mp = svgEl("path", {d:"M 0 1 L 10 5 L 0 9 z", fill:col});
    m.appendChild(mp);
    defs.appendChild(m);
    markerPaths[id] = mp;
  });
  svg.appendChild(defs);

  const vp = svgEl("g", {id:"viewport", transform:"translate(" + state.tx + "," + state.ty + ") scale(" + state.scale + ")"});
  svg.appendChild(vp);

  const laneG = svgEl("g", {id:"lanes"});
  const byLayer = Object.create(null);
  (IR.nodes || []).forEach(n => {
    if (!byLayer[n.layer]) byLayer[n.layer] = {minY: n.y, maxY: n.y + n.h};
    else { byLayer[n.layer].minY = Math.min(byLayer[n.layer].minY, n.y); byLayer[n.layer].maxY = Math.max(byLayer[n.layer].maxY, n.y + n.h); }
  });
  Object.keys(byLayer).sort((a, b) => Number(a) - Number(b)).forEach(lk => {
    const b = byLayer[lk];
    laneG.appendChild(svgEl("rect", {x: 12, y: b.minY - 12, width: state.contentW - 24, height: (b.maxY - b.minY) + 24, rx: 10, fill: cssVar("--lane")}));
    laneG.appendChild(svgEl("text", {x: 20, y: b.minY + 4, fill: cssVar("--muted"), "font-size": "10", "font-weight": "700", opacity: 0.65}, "L" + lk));
  });
  vp.appendChild(laneG);

  const frameG = svgEl("g", {id:"frames"});
  const hiddenBySub = Object.create(null);
  const collapsedSubBox = Object.create(null);
  const frameRecords = [];
  (IR.subsystems || []).forEach(sub => {
    const members = (sub.domains || []).map(id => nodeByID[id]).filter(Boolean);
    if (members.length < 2) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    members.forEach(m => {
      minX = Math.min(minX, m.x); minY = Math.min(minY, m.y);
      maxX = Math.max(maxX, m.x + m.w); maxY = Math.max(maxY, m.y + m.h);
    });
    const collapsed = !!state.collapsedSubs[sub.id];
    const pad = 12;
    const fg = svgEl("g");
    const boxX = minX - pad, boxY = minY - pad - 16, boxW = maxX - minX + pad * 2;
    const boxH = collapsed ? 46 : (maxY - minY + pad * 2 + 16);
    fg.appendChild(svgEl("rect", {
      x: boxX, y: boxY, width: boxW, height: boxH, rx: 12,
      fill: cssVar("--frame"), stroke: cssVar("--border"), "stroke-dasharray": collapsed ? "none" : "5 4", "stroke-width": 1.2
    }));
    const hdr = svgEl("text", {
      x: minX - pad + 10, y: minY - pad - 2, fill: cssVar("--accent"),
      "font-size": "11", "font-weight": "700", "font-family": "ui-monospace,monospace", style: "cursor:pointer"
    }, (collapsed ? "[+] " : "[-] ") + sub.label + " (" + members.length + ")");
    hdr.addEventListener("click", ev => {
      ev.stopPropagation();
      const willCollapse = !state.collapsedSubs[sub.id];
      state.collapsedSubs[sub.id] = willCollapse;
      if (willCollapse) {
        const subSet = new Set(sub.domains || []);
        if (state.selectedID && subSet.has(state.selectedID)) clearSelection();
        else if (state.pathTargetID && subSet.has(state.pathTargetID)) { state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null; }
      }
      overviewCache = null;
      render();
    });
    fg.appendChild(hdr);
    if (collapsed) {
      const totLOC = members.reduce((s, m) => s + (m.total_loc || 0), 0);
      fg.appendChild(svgEl("text", {x: minX - pad + 12, y: minY - pad + 18, fill: cssVar("--muted"), "font-size": "11"}, members.length + " domains collapsed | " + totLOC + " LOC — click header to expand"));
      collapsedSubBox[sub.id] = {id: sub.id, label: sub.label, x: boxX, y: boxY, w: boxW, h: boxH, domains: members.map(m => m.id)};
      members.forEach(m => { hiddenBySub[m.id] = sub.id; });
    }
    frameG.appendChild(fg);
    frameRecords.push({fg, domains: members.map(m => m.id), collapsed});
  });
  vp.appendChild(frameG);

  const edgeG = svgEl("g", {id:"edges"});
  const primarySet = new Set((IR.edges || []).map(e => e.from + "\0" + e.to));
  const diffAddSet = new Set((IR.diff_added_edges || []).map(p => p[0] + "\0" + p[1]));
  const edgeRecords = [];
  const superEdgeAgg = Object.create(null);

  (IR.all_edges || []).forEach(e => {
    const srcSub = hiddenBySub[e.from];
    const dstSub = hiddenBySub[e.to];
    if (srcSub || dstSub) {
      const src = srcSub || e.from;
      const dst = dstSub || e.to;
      if (src === dst) return;
      const sKey = src + "\0" + dst;
      const eKey = e.from + "\0" + e.to;
      if (!superEdgeAgg[sKey]) {
        superEdgeAgg[sKey] = {from: src, to: dst, items: []};
      }
      superEdgeAgg[sKey].items.push({e, isPrimary: primarySet.has(eKey), isDiffAdd: diffAddSet.has(eKey)});
      return;
    }
    const pts = e.points || [];
    if (pts.length < 2) return;
    const d = buildRoundedOrthoPath(pts, 6);
    const p = svgEl("path", {d, fill:"none", class:"edge-p"});
    p.appendChild(svgEl("title", null, e.from + " -> " + e.to + " (w=" + (e.weight || 1) + ")"));
    edgeG.appendChild(p);
    const hit = svgEl("path", {d, fill:"none", stroke:"transparent", "stroke-width":12, style:"cursor:pointer"});
    hit.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedID = null;
      state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null;
      state.selectedCoChange = null;
      state.selectedEdge = e;
      render();
    });
    edgeG.appendChild(hit);
    const key = e.from + "\0" + e.to;
    edgeRecords.push({edge: e, path: p, hit, key, isPrimary: primarySet.has(key), isDiffAdd: diffAddSet.has(key)});
  });

  // Synthesize aggregated super-edges touching collapsed subsystem frames so dependencies stay visible!
  const superEdgeRecords = [];
  Object.keys(superEdgeAgg).sort().forEach(sKey => {
    const agg = superEdgeAgg[sKey];
    const a = collapsedSubBox[agg.from] || nodeByID[agg.from];
    const b = collapsedSubBox[agg.to] || nodeByID[agg.to];
    if (!a || !b) return;
    const sameRow = Math.abs((a.y + a.h / 2) - (b.y + b.h / 2)) < 4;
    let pts;
    if (sameRow) {
      const x1 = Math.round(a.x + a.w / 2), y1 = Math.round(a.y + a.h);
      const x2 = Math.round(b.x + b.w / 2), y2 = Math.round(b.y + b.h);
      const uY = Math.round(Math.max(y1, y2) + 18);
      pts = [[x1, y1], [x1, uY], [x2, uY], [x2, y2]];
    } else {
      const down = (b.y + b.h / 2) >= (a.y + a.h / 2);
      const x1 = Math.round(a.x + a.w / 2), y1 = Math.round(down ? a.y + a.h : a.y);
      const x2 = Math.round(b.x + b.w / 2), y2 = Math.round(down ? b.y : b.y + b.h);
      const midY = Math.round((y1 + y2) / 2);
      pts = Math.abs(x1 - x2) <= 4 ? [[x1, y1], [x2, y2]] : [[x1, y1], [x1, midY], [x2, midY], [x2, y2]];
    }
    const d = buildRoundedOrthoPath(pts, 6);
    const p = svgEl("path", {d, fill:"none", class:"edge-p"});
    const fromLbl = (collapsedSubBox[agg.from] && collapsedSubBox[agg.from].label) || agg.from;
    const toLbl = (collapsedSubBox[agg.to] && collapsedSubBox[agg.to].label) || agg.to;
    const titleEl = svgEl("title", null, "");
    p.appendChild(titleEl);
    edgeG.appendChild(p);
    superEdgeRecords.push({from: agg.from, to: agg.to, fromLbl, toLbl, items: agg.items, path: p, titleEl});
  });

  const diffRemG = svgEl("g", {id:"diffRem"});
  const diffRemRecords = [];
  (IR.diff_removed_edges || []).forEach(pair => {
    const a = nodeByID[pair[0]], b = nodeByID[pair[1]];
    if (!a || !b || hiddenBySub[a.id] || hiddenBySub[b.id]) return;
    const d = buildRoundedOrthoPath([[a.x + a.w / 2, a.y + a.h], [a.x + a.w / 2, (a.y + a.h + b.y) / 2], [b.x + b.w / 2, (a.y + a.h + b.y) / 2], [b.x + b.w / 2, b.y]], 6);
    const p = svgEl("path", {d, fill:"none", stroke:cssVar("--danger"), "stroke-width":2, "stroke-dasharray":"6 4", "marker-end":"url(#arrow-rem)", opacity:0.85});
    p.appendChild(svgEl("title", null, "REMOVED EDGE: " + pair[0] + " -> " + pair[1]));
    diffRemG.appendChild(p);
    diffRemRecords.push({from: a.id, to: b.id, path: p});
  });
  edgeG.appendChild(diffRemG);

  const coG = svgEl("g", {id:"coChanges"});
  const coRecords = [];
  (IR.co_changes || []).forEach(cc => {
    const a = nodeByID[cc.from], b = nodeByID[cc.to];
    if (!a || !b || a.id === b.id || hiddenBySub[a.id] || hiddenBySub[b.id]) return;
    const x1 = a.x + a.w / 2, y1 = a.y + a.h / 2, x2 = b.x + b.w / 2, y2 = b.y + b.h / 2;
    const mx = (x1 + x2) / 2 + 30, my = (y1 + y2) / 2 - 25;
    const d = "M " + x1 + " " + y1 + " Q " + mx + " " + my + " " + x2 + " " + y2;
    const p = svgEl("path", {d, fill:"none", stroke:cssVar("--cochange"), "stroke-width":2, "stroke-dasharray":"5 4", "marker-end":"url(#arrow-co)", opacity:0.82});
    p.appendChild(svgEl("title", null, "Hidden Co-Change: " + cc.file_a + " <-> " + cc.file_b + " (lift " + cc.lift.toFixed(1) + "x) — click to generate co_change_guard"));
    coG.appendChild(p);
    const hit = svgEl("path", {d, fill:"none", stroke:"transparent", "stroke-width":12, style:"cursor:pointer"});
    hit.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedID = null; state.selectedEdge = null;
      state.selectedCoChange = cc;
      render();
    });
    coG.appendChild(hit);
    coRecords.push({from: a.id, to: b.id, path: p, hit});
  });
  edgeG.appendChild(coG);
  vp.appendChild(edgeG);

  const nodeG = svgEl("g", {id:"nodes"});
  const nodeRecords = [];
  allNodes.forEach(n => {
    if (hiddenBySub[n.id]) return;
    const g = svgEl("g", {transform:"translate(" + n.x + "," + n.y + ")", class:"node-g"});
    const rect = svgEl("rect", {width:n.w, height:n.h, rx:10, ry:10, fill:cssVar("--card"), filter:"url(#card-shadow)"});
    g.appendChild(rect);
    g.appendChild(svgEl("title", null, n.id + " | " + n.file_count + " files | " + n.total_loc + " LOC | in:" + n.in_degree + " out:" + n.out_degree + (n.summary ? (" — " + n.summary) : "")));
    const hasKB = !!(n.kb_notes && n.kb_notes.length);
    g.appendChild(svgEl("text", {x:12, y:24, fill:cssVar("--fg"), "font-size":"13", "font-weight":"600", "font-family":"ui-monospace,monospace"}, trunc(n.label, 22)));
    g.appendChild(svgEl("text", {x:12, y:43, fill:cssVar("--muted"), "font-size":"11"}, n.file_count + " files | " + n.total_loc + " LOC"));
    const tagEl = svgEl("text", {x:12, y:62, "font-size":"10.5", "font-weight":"600"}, "");
    g.appendChild(tagEl);
    if (hasKB) {
      g.appendChild(svgEl("text", {x:n.w - 10, y:62, "text-anchor":"end", fill:cssVar("--accent"), "font-size":"10.5"}, "KB:" + n.kb_notes.length));
    }
    g.addEventListener("click", ev => {
      ev.stopPropagation();
      state.selectedEdge = null;
      state.selectedCoChange = null;
      state.selectedCycleIdx = -1;
      if (ev.shiftKey && state.selectedID && state.selectedID !== n.id) {
        state.pathTargetID = n.id;
        const p = findShortestDomainPath(state.selectedID, n.id);
        state.pathNodes = p ? new Set(p) : null;
        state.pathEdges = new Set();
        if (p) { for (let i = 0; i < p.length - 1; i++) state.pathEdges.add(p[i] + "\0" + p[i + 1]); }
      } else {
        state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null;
        state.selectedID = (state.selectedID === n.id ? null : n.id);
      }
      render();
    });
    g.addEventListener("dblclick", ev => { ev.stopPropagation(); enterDrillDown(n.id); });
    nodeG.appendChild(g);
    nodeRecords.push({node: n, g, rect, tagEl});
  });
  vp.appendChild(nodeG);

  const flowBadgeG = svgEl("g", {id:"flowBadges"});
  vp.appendChild(flowBadgeG);

  overviewCache = {vp, markerPaths, frameRecords, edgeRecords, superEdgeRecords, nodeRecords, diffRemG, diffRemRecords, coG, coRecords, flowBadgeG, hiddenBySub, hiddenByFilter: Object.create(null)};
}

function updateOverviewStyles(){
  if (!overviewCache) buildOverviewDOM();
  const c = overviewCache;
  c.markerPaths["arrow"].setAttribute("fill", cssVar("--edge"));
  c.markerPaths["arrow-cycle"].setAttribute("fill", cssVar("--danger"));
  c.markerPaths["arrow-hi"].setAttribute("fill", cssVar("--accent"));
  c.markerPaths["arrow-co"].setAttribute("fill", cssVar("--cochange"));
  c.markerPaths["arrow-add"].setAttribute("fill", cssVar("--ok"));
  c.markerPaths["arrow-rem"].setAttribute("fill", cssVar("--danger"));

  const flowObj = activeFlowObj();
  const flowSet = flowObj ? new Set(flowObj.domains || []) : null;
  const activeStep = (flowObj && flowObj.steps && state.flowStepIdx >= 0) ? flowObj.steps[state.flowStepIdx] : null;
  const activeCycle = (state.selectedCycleIdx >= 0 && IR.cycles && IR.cycles[state.selectedCycleIdx]) ? new Set(IR.cycles[state.selectedCycleIdx]) : null;
  const focusInfo = (state.pathNodes || activeCycle) ? null : computeFocusSet();
  const focusSet = activeCycle || state.pathNodes || (focusInfo ? focusInfo.nodes : null);
  const q = state.query.trim().toLowerCase();

  c.diffRemG.style.display = state.lens === "diff" ? "" : "none";
  c.coG.style.display = state.lens === "health" ? "" : "none";

  const hiddenByFilter = Object.create(null);
  allNodes.forEach(n => {
    const hideFound = state.hideFoundations && n.role === "shared_foundation";
    const hideDiff = state.diffOnly && IR.has_diff && !n.diff_status;
    if (hideFound || hideDiff) hiddenByFilter[n.id] = true;
  });
  c.hiddenByFilter = hiddenByFilter;

  (c.frameRecords || []).forEach(fr => {
    const visCount = fr.domains.filter(id => !hiddenByFilter[id]).length;
    fr.fg.style.display = (fr.collapsed ? visCount > 0 : visCount >= 2) ? "" : "none";
  });
  (c.diffRemRecords || []).forEach(r => {
    r.path.style.display = (hiddenByFilter[r.from] || hiddenByFilter[r.to]) ? "none" : "";
  });
  (c.coRecords || []).forEach(r => {
    const hide = !!(hiddenByFilter[r.from] || hiddenByFilter[r.to]);
    r.path.style.display = hide ? "none" : "";
    r.hit.style.display = hide ? "none" : "";
  });

  const minW = Math.max(1, state.minWeight || 1);
  const edgeByKey = Object.create(null);
  c.edgeRecords.forEach(rec => {
    edgeByKey[rec.key] = rec;
    const e = rec.edge;
    if (hiddenByFilter[e.from] || hiddenByFilter[e.to]) {
      rec.path.style.display = "none";
      rec.hit.style.display = "none";
      return;
    }
    const isSelEdge = state.selectedEdge && state.selectedEdge.from === e.from && state.selectedEdge.to === e.to;
    const inPath = state.pathEdges && state.pathEdges.has(rec.key);
    let dirMatch = false;
    if (focusInfo) {
      const df = focusInfo.distDown[e.from], dt = focusInfo.distDown[e.to];
      const uf = focusInfo.distUp[e.from], ut = focusInfo.distUp[e.to];
      const downEdge = df !== undefined && dt !== undefined && dt === df + 1;
      const upEdge = ut !== undefined && uf !== undefined && uf === ut + 1;
      dirMatch = state.focusDir === "down" ? downEdge : (state.focusDir === "up" ? upEdge : (downEdge || upEdge));
    }
    const inCycleSel = activeCycle && activeCycle.has(e.from) && activeCycle.has(e.to) && e.is_cycle;
    const inFocus = focusSet && focusSet.has(e.from) && focusSet.has(e.to) && (activeCycle ? inCycleSel : (state.pathNodes ? inPath : dirMatch));
    const inFlow = flowSet && flowSet.has(e.from) && flowSet.has(e.to);
    const isActiveStep = activeStep && activeStep.from === e.from && activeStep.to === e.to;
    const passesWeight = (e.weight || 1) >= minW || e.is_cycle || isSelEdge || inPath || inCycleSel || isActiveStep || (state.lens === "diff" && rec.isDiffAdd);
    const show = passesWeight && (state.showTransitive || rec.isPrimary || isSelEdge || inPath || inFocus || inFlow || (state.lens === "diff" && rec.isDiffAdd));
    rec.path.style.display = show ? "" : "none";
    rec.hit.style.display = show ? "" : "none";
    if (!show) return;

    const hi = isSelEdge || inPath || inFocus || inFlow || isActiveStep;
    let stroke = cssVar("--edge"), marker = "url(#arrow)", dash = e.transitive ? "3 3" : "none";
    if (e.is_cycle) { stroke = cssVar("--danger"); marker = "url(#arrow-cycle)"; dash = "6 3"; }
    else if (state.lens === "diff" && rec.isDiffAdd) { stroke = cssVar("--ok"); marker = "url(#arrow-add)"; dash = "none"; }
    else if (hi) { stroke = cssVar("--accent"); marker = "url(#arrow-hi)"; }

    let opacity = e.transitive ? 0.25 : 0.72;
    const dim = (focusSet && !inFocus && !inPath) || (flowSet && !inFlow) || (state.lens === "diff" && IR.has_diff && !rec.isDiffAdd && !(nodeByID[e.from] && nodeByID[e.from].diff_status) && !(nodeByID[e.to] && nodeByID[e.to].diff_status));
    if (isActiveStep || isSelEdge || inPath) opacity = 1;
    rec.path.setAttribute("stroke", stroke);
    rec.path.setAttribute("marker-end", marker);
    rec.path.setAttribute("stroke-dasharray", dash);
    rec.path.setAttribute("stroke-width", edgeStrokeWidth(e.weight, hi || e.is_cycle).toFixed(2));
    rec.path.setAttribute("opacity", String(opacity));
    rec.path.classList.toggle("edge-dim", !!dim && !isSelEdge && !isActiveStep);
    rec.path.classList.toggle("edge-hi", isSelEdge || isActiveStep || inPath);
  });

  (c.superEdgeRecords || []).forEach(rec => {
    let activeWeight = 0, activeCount = 0;
    let activeCycle = false, activeDiffAdd = false, activeFocus = false, activeFlow = false, activeDiffTouch = false;
    rec.items.forEach(it => {
      const e = it.e;
      if (hiddenByFilter[e.from] || hiddenByFilter[e.to]) return;
      const inFlow = !!(flowSet && flowSet.has(e.from) && flowSet.has(e.to));
      const inFocus = !!(focusSet && focusSet.has(e.from) && focusSet.has(e.to));
      const visKind = state.showTransitive || it.isPrimary || inFocus || inFlow || (state.lens === "diff" && it.isDiffAdd);
      if (!visKind) return;
      activeCount += 1;
      activeWeight += (e.weight || 1);
      if (e.is_cycle) activeCycle = true;
      if (it.isDiffAdd) activeDiffAdd = true;
      if (inFocus) activeFocus = true;
      if (inFlow) activeFlow = true;
      if ((nodeByID[e.from] && nodeByID[e.from].diff_status) || (nodeByID[e.to] && nodeByID[e.to].diff_status)) activeDiffTouch = true;
    });
    const passesWeight = activeWeight >= minW || activeCycle || activeFocus || activeFlow || (state.lens === "diff" && activeDiffAdd);
    const show = activeCount > 0 && passesWeight;
    rec.path.style.display = show ? "" : "none";
    if (!show) return;
    rec.titleEl.textContent = rec.fromLbl + " -> " + rec.toLbl + " (" + activeCount + " edges, w=" + activeWeight + ")";
    const hi = activeFocus || activeFlow;
    let stroke = cssVar("--edge"), marker = "url(#arrow)", dash = "6 3";
    if (activeCycle) { stroke = cssVar("--danger"); marker = "url(#arrow-cycle)"; }
    else if (state.lens === "diff" && activeDiffAdd) { stroke = cssVar("--ok"); marker = "url(#arrow-add)"; dash = "none"; }
    else if (hi) { stroke = cssVar("--accent"); marker = "url(#arrow-hi)"; }
    const dim = (focusSet && !activeFocus) || (flowSet && !activeFlow) || (state.lens === "diff" && IR.has_diff && !activeDiffAdd && !activeDiffTouch);
    rec.path.setAttribute("stroke", stroke);
    rec.path.setAttribute("marker-end", marker);
    rec.path.setAttribute("stroke-dasharray", dash);
    rec.path.setAttribute("stroke-width", edgeStrokeWidth(activeWeight, hi || activeCycle).toFixed(2));
    rec.path.setAttribute("opacity", hi ? "0.95" : "0.78");
    rec.path.classList.toggle("edge-dim", !!dim);
    rec.path.classList.toggle("edge-hi", hi);
  });

  let matchCnt = 0;
  let firstMatchPt = null;
  c.nodeRecords.forEach(rec => {
    const n = rec.node;
    if (hiddenByFilter[n.id]) {
      rec.g.style.display = "none";
      return;
    }
    rec.g.style.display = "";
    const isSelected = state.selectedID === n.id || state.pathTargetID === n.id || (activeCycle && activeCycle.has(n.id));
    const isSelEdgeEnd = state.selectedEdge && (state.selectedEdge.from === n.id || state.selectedEdge.to === n.id);
    const matchSearch = !q || n.id.toLowerCase().includes(q) || (n.files || []).some(f => f.path.toLowerCase().includes(q) || (f.top_symbols || []).some(s => s.toLowerCase().includes(q)));
    if (q && matchSearch) {
      matchCnt++;
      if (!firstMatchPt) firstMatchPt = [n.x + n.w / 2, n.y + n.h / 2];
    }
    const diffDim = state.lens === "diff" && IR.has_diff && !n.diff_status;
    const dim = (focusSet && !focusSet.has(n.id)) || (flowSet && !flowSet.has(n.id)) || !matchSearch || diffDim;
    rec.g.classList.toggle("node-dim", !!dim && !isSelected && !isSelEdgeEnd);

    const stroke = (isSelected || isSelEdgeEnd) ? cssVar("--accent") : nodeStroke(n);
    rec.rect.setAttribute("fill", cssVar("--card"));
    rec.rect.setAttribute("stroke", stroke);
    rec.rect.setAttribute("stroke-width", (isSelected || isSelEdgeEnd) ? "2.8" : "1.8");
    rec.rect.setAttribute("stroke-dasharray", n.diff_status === "hop2" ? "5 3" : "none");

    let tagTxt = "in:" + n.in_degree + " out:" + n.out_degree;
    if (state.lens === "health") {
      if ((n.hotspot_score || 0) > 0 || (n.rework_rate || 0) > 0) {
        tagTxt = "hot " + (n.hotspot_score || 0).toFixed(1) + " | rw " + Math.round((n.rework_rate || 0) * 100) + "%";
      } else {
        tagTxt = "CC " + (n.max_complexity || 0) + " | clones " + (n.clone_count || 0);
      }
    }
    else if (state.lens === "diff" && n.diff_status) tagTxt = n.diff_status.toUpperCase();
    else if (n.role === "composition_root") tagTxt = "ROOT";
    else if (n.role === "shared_foundation") tagTxt = "FOUNDATION";
    if (n.kb_notes && n.kb_notes.length) tagTxt = trunc(tagTxt, 18);
    rec.tagEl.textContent = tagTxt;
    rec.tagEl.setAttribute("fill", stroke);
  });

  clearEl(c.flowBadgeG);
  if (flowObj && flowObj.steps && flowObj.steps.length) {
    flowObj.steps.forEach((st, idx) => {
      const a = nodeByID[st.from], b = nodeByID[st.to];
      if (!a || !b || c.hiddenBySub[st.from] || c.hiddenBySub[st.to] || hiddenByFilter[st.from] || hiddenByFilter[st.to]) return;
      const er = edgeByKey[st.from + "\0" + st.to];
      const mid = (er && er.edge && er.edge.points && er.edge.points.length >= 2)
        ? polylineMidpoint(er.edge.points)
        : [(a.x + a.w / 2 + b.x + b.w / 2) / 2, (a.y + a.h / 2 + b.y + b.h / 2) / 2];
      const mx = mid[0], my = mid[1];
      const isCur = idx === state.flowStepIdx;
      const pg = svgEl("g", {style:"cursor:pointer"});
      pg.appendChild(svgEl("circle", {cx:mx, cy:my, r: isCur ? 13 : 10, fill: isCur ? cssVar("--changed") : cssVar("--accent"), stroke:cssVar("--bg"), "stroke-width":2}));
      pg.appendChild(svgEl("text", {x:mx, y:my + 4, "text-anchor":"middle", fill:"#fff", "font-size":"10.5", "font-weight":"700"}, String(st.step)));
      pg.addEventListener("click", ev => { ev.stopPropagation(); state.flowStepIdx = idx; focusFlowStep(st); render(); });
      c.flowBadgeG.appendChild(pg);
    });
  }
  updateSearchMatchCount(matchCnt, firstMatchPt);
  applyTransform();
  renderMinimap();
}

// Side Inspector (Path Finder, Co-Change TOML, File + Level-2 Symbol Calls, Domain) & Command Palette.
function isCollapsedCard(id){
  const n = nodeByID[id];
  return !!(n && n.collapsed_domains && n.collapsed_domains.length);
}
function domainRuleGlob(id){
  const n = nodeByID[id];
  if (n && n.dir_prefix) return escToml(n.dir_prefix) + "/**";
  if (id === "root") return "*";
  return escToml(id) + "/**";
}

function renderInspector(){
  clearEl(inspector);
  if (state.selectedID && state.pathTargetID) {
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Path Finder (Shift+Click)"));
    s.appendChild(el("div", "mono", state.selectedID + " -> " + state.pathTargetID));
    const p = findShortestDomainPath(state.selectedID, state.pathTargetID);
    if (p) {
      s.appendChild(el("div", "muted", "Shortest path (" + (p.length - 1) + " hops):"));
      p.forEach((d, i) => s.appendChild(el("div", "item mono", (i + 1) + ". " + d)));
      if (!isCollapsedCard(state.selectedID) && !isCollapsedCard(state.pathTargetID)) {
        const maxHops = Math.max(2, p.length - 1);
        const toml = "[[rules]]\nid = \"NO_" + state.selectedID.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "_TO_" + state.pathTargetID.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "\"\nkind = \"boundary_deny\"\nseverity = \"blocker\"\nmax_hops = " + maxHops + "\nscope = [\"" + domainRuleGlob(state.selectedID) + "\"]\ndeny_targets = [\"" + domainRuleGlob(state.pathTargetID) + "\"]\nmessage = \"Forbid dependency path from " + escToml(state.selectedID) + " to " + escToml(state.pathTargetID) + "\"";
        const btn = el("button", null, "Copy boundary_deny TOML");
        btn.style.marginTop = "8px";
        btn.addEventListener("click", () => { copyText(toml); btn.textContent = "Copied!"; setTimeout(() => { btn.textContent = "Copy boundary_deny TOML"; }, 1200); });
        s.appendChild(btn);
      }
    } else {
      s.appendChild(el("div", "muted", "No directed dependency path found."));
    }
    inspector.appendChild(s);
    return;
  }

  if (state.selectedCoChange) {
    const cc = state.selectedCoChange;
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Hidden Co-Change Pair"));
    s.appendChild(el("div", "mono", cc.file_a));
    s.appendChild(el("div", "mono", cc.file_b));
    [["Confidence", Math.round((cc.prob || 0) * 100) + "%"], ["Lift", (cc.lift || 0).toFixed(1) + "x"]].forEach(([k, v]) => {
      const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); s.appendChild(r);
    });
    const toml = "[[rules]]\nid = \"COCHANGE_" + cc.from.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "_" + cc.to.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "\"\nkind = \"co_change_guard\"\nseverity = \"advisory\"\ntrigger = \"exported_signature\"\nscope = [\"" + escToml(cc.file_a) + "\"]\ntarget = [\"" + escToml(cc.file_b) + "\"]\nmessage = \"Keep co-evolving files synchronized\"";
    const btn = el("button", null, "Copy co_change_guard TOML");
    btn.style.marginTop = "8px";
    btn.addEventListener("click", () => { copyText(toml); btn.textContent = "Copied!"; setTimeout(() => { btn.textContent = "Copy co_change_guard TOML"; }, 1200); });
    s.appendChild(btn);
    inspector.appendChild(s);
    return;
  }

  if (state.selectedFile) {
    const domKey = state.drillDomain || state.selectedID;
    const dom = domKey ? nodeByID[domKey] : null;
    const fc = dom && (dom.files || []).find(f => f.path === state.selectedFile);
    if (fc) {
      const head = el("div", "sec");
      head.appendChild(el("h3", null, "File Inspector"));
      head.appendChild(el("div", "mono", fc.path));
      [["Language", fc.lang], ["LOC", fc.loc], ["Hotspot Score", (fc.hotspot_score || 0).toFixed(1)], ["90d Churn", fc.churn_90d || 0], ["Exports", fc.exports], ["Dependents", fc.dependents || 0], ["Max CC / Nesting", (fc.complexity || 0) + " / " + (fc.nesting || 0)]].forEach(([k, v]) => {
        const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); head.appendChild(r);
      });
      const btnRow = el("div", "btn-row");
      const cBtn = el("button", null, "Copy loup ctx");
      cBtn.addEventListener("click", () => { copyText("loup ctx " + fc.path); cBtn.textContent = "Copied!"; setTimeout(() => { cBtn.textContent = "Copy loup ctx"; }, 1200); });
      btnRow.appendChild(cBtn);
      const ideHref = buildIDELink(fc.path, 1);
      if (ideHref) {
        const a = el("a", "ide-link", "Open in " + (IR.ide || "vscode"));
        a.href = ideHref;
        btnRow.appendChild(a);
      }
      const bBtn = el("button", null, "Domain Info");
      bBtn.addEventListener("click", () => { state.selectedFile = null; render(); });
      btnRow.appendChild(bBtn);
      head.appendChild(btnRow);
      inspector.appendChild(head);

      if (fc.top_symbols && fc.top_symbols.length) {
        const s = el("div", "sec"); s.appendChild(el("h3", null, "Top Exported Symbols"));
        fc.top_symbols.forEach((sym, idx) => {
          const ln = (fc.top_symbol_lines && fc.top_symbol_lines[idx]) || 1;
          const symHref = buildIDELink(fc.path, ln);
          if (symHref) {
            const a = el("a", "item mono ide-link", sym + " :L" + ln);
            a.href = symHref;
            a.style.display = "block";
            s.appendChild(a);
          } else {
            s.appendChild(el("div", "item mono", sym + " :L" + ln));
          }
        });
        inspector.appendChild(s);
      }
      const symEdges = (dom.symbol_edges || []).filter(se => se.from_file === fc.path || se.to_file === fc.path);
      if (symEdges.length) {
        const s = el("div", "sec"); s.appendChild(el("h3", null, "Symbol Call Graph (" + symEdges.length + ")"));
        if (IR.symbol_edges_trimmed) {
          s.appendChild(el("span", "badge", "Trimmed (large-repo cap)"));
        }
        symEdges.slice(0, 24).forEach(se => {
          const arrow = se.kind === "extends" ? " extends " : " -> ";
          s.appendChild(el("div", "item mono", se.from_sym + arrow + se.to_sym + " (" + se.to_file.split("/").pop() + ")"));
        });
        inspector.appendChild(s);
      }
      if (fc.routes && fc.routes.length) {
        const s = el("div", "sec"); s.appendChild(el("h3", null, "Routes"));
        fc.routes.forEach(rt => s.appendChild(el("div", "item mono", rt)));
        inspector.appendChild(s);
      }
      if (fc.tables && fc.tables.length) {
        const s = el("div", "sec"); s.appendChild(el("h3", null, "SQL Tables"));
        fc.tables.forEach(tb => s.appendChild(el("span", "badge", tb)));
        inspector.appendChild(s);
      }
      return;
    }
  }

  const n = state.selectedID ? nodeByID[state.selectedID] : null;
  if (!n && state.selectedEdge) {
    const e = state.selectedEdge;
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Dependency Edge"));
    s.appendChild(el("div", "mono", e.from + " -> " + e.to));
    [["Weight", e.weight || 1], ["Cycle Edge", e.is_cycle ? "Yes" : "No"], ["Transitive", e.transitive ? "Yes" : "No"]].forEach(([k, v]) => {
      const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); s.appendChild(r);
    });
    const evList = IR.edge_evidence && IR.edge_evidence[e.from + " -> " + e.to];
    if (evList && evList.length) {
      const evSec = el("div", "sec");
      evSec.appendChild(el("h3", null, "Edge Evidence (Top Imports / Calls)"));
      evList.forEach(item => evSec.appendChild(el("div", "item mono", item)));
      inspector.appendChild(s);
      inspector.appendChild(evSec);
    }
    if (!isCollapsedCard(e.from) && !isCollapsedCard(e.to)) {
      const toml = "[[rules]]\nid = \"NO_" + e.from.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "_TO_" + e.to.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase() + "\"\nkind = \"boundary_deny\"\nseverity = \"blocker\"\nscope = [\"" + domainRuleGlob(e.from) + "\"]\ndeny_targets = [\"" + domainRuleGlob(e.to) + "\"]\nmessage = \"Keep " + escToml(e.from) + " decoupled from " + escToml(e.to) + "\"";
      const btn = el("button", null, "Copy boundary_deny TOML");
      btn.style.marginTop = "8px";
      btn.addEventListener("click", () => { copyText(toml); btn.textContent = "Copied TOML!"; setTimeout(() => { btn.textContent = "Copy boundary_deny TOML"; }, 1400); });
      s.appendChild(btn);
    }
    if (!evList || !evList.length) inspector.appendChild(s);
    return;
  }

  if (!n) {
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Repository Overview"));
    [["Domains", allNodes.length], ["Primary Edges", (IR.edges || []).length], ["Cycles (SCC)", (IR.cycles || []).length], ["Hidden Co-Changes", (IR.co_changes || []).length], ["Indexed Flows", (IR.flows || []).length]].forEach(([k, v]) => {
      const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); s.appendChild(r);
    });
    if (IR.degraded_notice) {
      s.appendChild(el("span", "badge warn", IR.degraded_notice));
    } else if (IR.symbol_edges_trimmed) {
      s.appendChild(el("span", "badge", "Symbol edges trimmed (large-repo cap)"));
    }
    s.appendChild(el("p", "muted", "Click domain to focus, Shift+Click two domains for path finder, click edge for evidence + boundary_deny TOML, double-click to drill down, or press / for Command Palette."));
    inspector.appendChild(s);

    if (IR.cycles && IR.cycles.length) {
      const cycSec = el("div", "sec");
      cycSec.appendChild(el("h3", null, "Cycle Explorer (" + IR.cycles.length + " SCC)"));
      IR.cycles.forEach((cyc, idx) => {
        const isAct = state.selectedCycleIdx === idx;
        const row = el("div", "item mono cycle-row" + (isAct ? " active" : ""), "#" + (idx + 1) + ": " + cyc.join(" <-> "));
        row.addEventListener("click", () => {
          state.selectedID = null;
          state.selectedEdge = null;
          state.selectedCoChange = null;
          state.pathTargetID = null; state.pathNodes = null; state.pathEdges = null;
          if (state.drillDomain || (state.lens === "health" && state.healthView === "treemap")) {
            state.drillDomain = null;
            state.healthView = "graph";
            overviewCache = null;
          }
          state.selectedCycleIdx = isAct ? -1 : idx;
          render();
          if (state.selectedCycleIdx >= 0) {
            const pts = cyc.map(id => nodeByID[id]).filter(Boolean);
            if (pts.length) {
              const cx = pts.reduce((a, m) => a + m.x + m.w / 2, 0) / pts.length;
              const cy = pts.reduce((a, m) => a + m.y + m.h / 2, 0) / pts.length;
              panToPoint(cx, cy);
            }
          }
        });
        cycSec.appendChild(row);
      });
      inspector.appendChild(cycSec);
    }

    if (IR.changed_files && IR.changed_files.length) {
      const cs = el("div", "sec");
      cs.appendChild(el("h3", null, "Changed Files (" + IR.changed_files.length + ")"));
      IR.changed_files.slice(0, 24).forEach(cf => {
        const ownerNode = allNodes.find(dn => (dn.files || []).some(f => f.path === cf));
        const row = el("div", "item mono", cf);
        if (ownerNode) {
          row.style.cursor = "pointer";
          row.addEventListener("click", () => {
            clearSelection();
            state.drillDomain = ownerNode.id;
            state.selectedID = ownerNode.id;
            state.selectedFile = cf;
            overviewCache = null;
            render();
            fitView();
          });
        }
        cs.appendChild(row);
      });
      inspector.appendChild(cs);
    }

    if (IR.impacted_tests && IR.impacted_tests.length) {
      const ts = el("div", "sec");
      ts.appendChild(el("h3", null, "Impacted Tests (" + IR.impacted_tests.length + ")"));
      IR.impacted_tests.slice(0, 12).forEach(t => ts.appendChild(el("div", "item mono", t)));
      inspector.appendChild(ts);
    }
    if (IR.health) {
      const hs = el("div", "sec");
      hs.appendChild(el("h3", null, "Studio Health KPIs"));
      [["First-Green Rate", IR.health.total_sessions ? ((IR.health.first_green_rate || 0)*100).toFixed(1) + "%" : "n/a"], ["14d Code Rework", ((IR.health.overall_rework_rate || 0)*100).toFixed(1) + "%"], ["AST Clone Ratio", ((IR.health.ast_clone_ratio || 0)*100).toFixed(1) + "%"], ["Hook Loop-Breaks", IR.health.loop_breaks || 0]].forEach(([k, v]) => {
        const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); hs.appendChild(r);
      });
      inspector.appendChild(hs);
    }
    return;
  }

  const head = el("div", "sec");
  head.appendChild(el("h3", null, "Domain Inspector"));
  head.appendChild(el("div", "mono", n.id));
  if (n.summary) head.appendChild(el("p", null, n.summary));
  if (n.owner) { const r = el("div", "kv"); r.appendChild(el("span", "muted", "Owner")); r.appendChild(el("span", "mono", n.owner)); head.appendChild(r); }
  [["Hotspot Score", (n.hotspot_score || 0).toFixed(1)], ["90d Churn", n.churn_90d || 0], ["14d Rework", ((n.rework_rate || 0)*100).toFixed(1) + "%"], ["AST Clones", n.clone_count || 0], ["Bus Factor", n.bus_factor || "n/a"], ["Files", n.file_count + (n.test_count ? " (+" + n.test_count + " tests)" : "")], ["Total LOC", n.total_loc], ["Max CC / Nesting", (n.max_complexity || 0) + " / " + (n.max_nesting || 0)], ["Fan-In / Out", n.in_degree + " / " + n.out_degree]].forEach(([k, v]) => {
    const r = el("div", "kv"); r.appendChild(el("span", "muted", k)); r.appendChild(el("strong", null, v)); head.appendChild(r);
  });
  const btnRow = el("div", "btn-row");
  const cBtn = el("button", null, "Copy loup ctx");
  cBtn.addEventListener("click", () => { copyText("loup ctx " + n.id); cBtn.textContent = "Copied!"; setTimeout(() => { cBtn.textContent = "Copy loup ctx"; }, 1200); });
  const dBtn = el("button", null, "Drill Down");
  dBtn.addEventListener("click", () => enterDrillDown(n.id));
  btnRow.appendChild(cBtn); btnRow.appendChild(dBtn); head.appendChild(btnRow);
  inspector.appendChild(head);

  if (n.collapsed_domains && n.collapsed_domains.length) {
    const s = el("div", "sec");
    s.appendChild(el("h3", null, "Collapsed Domains (" + n.collapsed_domains.length + ")"));
    n.collapsed_domains.forEach(cd => {
      const row = el("div", "item");
      row.style.display = "flex";
      row.style.justifyContent = "space-between";
      row.style.alignItems = "center";
      row.style.gap = "6px";
      row.appendChild(el("span", "mono", cd));
      const b = el("button", null, "Copy scope");
      b.style.padding = "2px 6px";
      b.style.fontSize = "11px";
      b.addEventListener("click", () => {
        const arg = /[\s"']/.test(cd) ? JSON.stringify(cd) : cd;
        copyText("loup map --scope " + arg);
        b.textContent = "Copied!";
        setTimeout(() => { b.textContent = "Copy scope"; }, 1200);
      });
      row.appendChild(b);
      s.appendChild(row);
    });
    inspector.appendChild(s);
  }
  if (n.symbol_edges && n.symbol_edges.length) {
    const s = el("div", "sec"); s.appendChild(el("h3", null, "Symbol Calls (" + n.symbol_edges.length + ")"));
    if (IR.symbol_edges_trimmed) {
      s.appendChild(el("span", "badge", "Trimmed (large-repo cap)"));
    }
    n.symbol_edges.slice(0, 14).forEach(se => s.appendChild(el("div", "item mono", se.from_sym + " -> " + se.to_sym)));
    inspector.appendChild(s);
  }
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
}

function buildPaletteItems(q){
  const low = q.trim().toLowerCase();
  const out = [];
  allNodes.forEach(n => {
    if (!low || n.id.toLowerCase().includes(low)) {
      out.push({kind:"domain", label:n.id, meta:n.file_count + " files", run:() => {
        const wasDrill = !!state.drillDomain;
        clearSelection();
        state.drillDomain = null;
        state.lens = state.lens === "metrics" ? "arch" : state.lens;
        state.selectedID = n.id;
        overviewCache = null;
        render();
        if (wasDrill) fitView();
      }});
    }
    (n.files || []).forEach(f => {
      if (!low || f.path.toLowerCase().includes(low)) {
        out.push({kind:"file", label:f.path, meta:f.loc + " LOC", run:() => {
          clearSelection();
          state.lens = state.lens === "metrics" ? "arch" : state.lens;
          state.drillDomain = n.id;
          state.selectedID = n.id;
          state.selectedFile = f.path;
          overviewCache = null;
          render();
          fitView();
        }});
      }
      if (low) {
        (f.top_symbols || []).forEach(sym => {
          if (sym.toLowerCase().includes(low)) {
            out.push({kind:"symbol", label:sym + " (" + f.path.split("/").pop() + ")", meta:n.id, run:() => {
              clearSelection();
              state.lens = "arch";
              state.drillDomain = n.id;
              state.selectedID = n.id;
              state.selectedFile = f.path;
              overviewCache = null;
              render();
              fitView();
            }});
          }
        });
      }
    });
  });
  (IR.flows || []).forEach(fl => {
    if (!low || fl.label.toLowerCase().includes(low)) {
      out.push({kind:"flow", label:fl.label, meta:(fl.steps ? fl.steps.length : 0) + " steps", run:() => {
        const wasDrill = !!state.drillDomain;
        clearSelection();
        state.lens = "arch";
        state.drillDomain = null;
        state.flowID = fl.id;
        state.flowStepIdx = 0;
        overviewCache = null;
        render();
        if (wasDrill) fitView();
      }});
    }
  });
  return out.slice(0, 30);
}

let paletteItems = [];
function openPalette(){
  state.paletteOpen = true;
  state.paletteIdx = 0;
  paletteMask.style.display = "flex";
  paletteInput.value = "";
  renderPaletteList();
  paletteInput.focus();
}
function closePalette(){
  state.paletteOpen = false;
  paletteMask.style.display = "none";
}
function renderPaletteList(){
  paletteItems = buildPaletteItems(paletteInput.value);
  if (state.paletteIdx >= paletteItems.length) state.paletteIdx = Math.max(0, paletteItems.length - 1);
  clearEl(paletteList);
  paletteItems.forEach((it, idx) => {
    const row = el("div", "pal-row" + (idx === state.paletteIdx ? " active" : ""));
    row.appendChild(el("span", "mono", "[" + it.kind + "] " + it.label));
    row.appendChild(el("span", "muted", it.meta));
    row.addEventListener("click", () => { closePalette(); it.run(); });
    paletteList.appendChild(row);
  });
}

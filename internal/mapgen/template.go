package mapgen

import (
	_ "embed"
	"strings"
)

//go:embed assets/style.css
var embeddedStyleCSS string

//go:embed assets/treemap.js
var embeddedTreemapJS string

//go:embed assets/metrics.js
var embeddedMetricsJS string

//go:embed assets/overview.js
var embeddedOverviewJS string

//go:embed assets/drilldown.js
var embeddedDrilldownJS string

//go:embed assets/inspector.js
var embeddedInspectorJS string

//go:embed assets/app.js
var embeddedAppJS string

// minifyAssetSafe performs a zero-risk line-level comment & indentation strip on embedded JS/CSS
// without touching string literals, template strings, regexes, or newline ASI boundaries.
func minifyAssetSafe(src string, isCSS bool) string {
	if isCSS {
		for {
			start := strings.Index(src, "/*")
			if start < 0 {
				break
			}
			end := strings.Index(src[start+2:], "*/")
			if end < 0 {
				break
			}
			src = src[:start] + src[start+2+end+2:]
		}
	}
	lines := strings.Split(src, "\n")
	var b strings.Builder
	b.Grow(len(src))
	for _, raw := range lines {
		ln := strings.TrimSpace(raw)
		if ln == "" {
			continue
		}
		if !isCSS && strings.HasPrefix(ln, "//") {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(ln)
	}
	return b.String()
}

// buildCombinedAppJS bundles all pure-DOM frontend modules into ONE single IIFE inside ONE <script> tag
// so map.html stays zero-CDN, file://-safe, and preserves the exact 2 </script> security invariant.
func buildCombinedAppJS() string {
	mods := []string{
		embeddedAppJS,
		embeddedOverviewJS,
		embeddedDrilldownJS,
		embeddedInspectorJS,
		embeddedTreemapJS,
		embeddedMetricsJS,
	}
	var b strings.Builder
	b.Grow(32 * 1024)
	b.WriteString("(function(){\n\"use strict\";\n")
	for _, m := range mods {
		b.WriteString(minifyAssetSafe(m, false))
		b.WriteByte('\n')
	}
	b.WriteString("})();")
	return b.String()
}

const mapHTMLTemplate = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Loup Architecture Map — __LOUP_TITLE__</title>
<style>
__LOUP_STYLE_CSS__
</style>
</head>
<body>
<div id="app">
  <header>
    <span class="brand">LOUP STUDIO</span>
    <span id="repoTitle" class="muted"></span>
    <div class="tabs">
      <button id="lens-arch" class="active">Architecture</button>
      <button id="lens-diff">Diff &amp; Blast</button>
      <button id="lens-health">Hotspots &amp; Debt</button>
      <button id="lens-metrics">Metrics &amp; Rules</button>
    </div>
    <select id="flowSelect" title="Trace execution flow"><option value="">Flow Tracer: All</option></select>
    <input id="searchBox" type="search" placeholder="Filter graph...">
    <span id="searchCount" class="muted mono"></span>
    <button id="btnPalette" title="Command Palette (/ or Ctrl+K)">Cmd+K</button>
    <button id="toggleTrans" title="Toggle transitive edges">Transitive: Off</button>
    <div class="spacer"></div>
    <button id="btnZoomIn" title="Zoom in">+</button>
    <button id="btnZoomOut" title="Zoom out">-</button>
    <button id="btnFit" title="Fit to screen">Fit</button>
    <button id="btnMermaid" title="Copy Mermaid flowchart (Shift+Click to download .mmd)">Mermaid</button>
    <button id="btnSVG" title="Download SVG">SVG</button>
    <button id="btnPNG" title="Download PNG (offline)">PNG</button>
    <button id="btnTheme" title="Toggle Dark/Light">Theme</button>
  </header>
  <div id="subbar">
    <div id="breadcrumbs"></div>
    <div class="spacer"></div>
    <button id="toggleFoundations" title="Hide shared foundation domains and their edges">Hide Foundations</button>
    <select id="minWeight" title="Minimum edge weight filter">
      <option value="1">Edges: 1+</option>
      <option value="2">Edges: 2+</option>
      <option value="5">Edges: 5+</option>
    </select>
    <button id="toggleDiffOnly" title="Hide untouched domains (Diff Only)">Diff Only</button>
    <span class="muted">Focus:</span>
    <div class="seg">
      <button id="focus-all" class="active">All</button>
      <button id="focus-up">Upstream</button>
      <button id="focus-down">Downstream</button>
    </div>
    <input id="hopSlider" type="range" min="1" max="3" value="1" title="Focus hops (1-3)">
    <span id="hopVal" class="mono muted">1h</span>
  </div>
  <main id="stage">
    <div id="flowStepper"></div>
    <div id="treemapBar">
      <div class="seg">
        <button id="hv-graph" class="active">Graph</button>
        <button id="hv-treemap">Treemap</button>
      </div>
      <select id="tmArea" title="Treemap tile area">
        <option value="loc">Area: LOC</option>
        <option value="files">Area: Files</option>
      </select>
      <select id="tmColor" title="Treemap tile color">
        <option value="hotspot">Color: Hotspot (Churn x CC)</option>
        <option value="rework">Color: 14d Rework</option>
        <option value="clones">Color: AST Clones</option>
        <option value="bus_factor">Color: Bus Factor</option>
      </select>
    </div>
    <svg id="svg" xmlns="http://www.w3.org/2000/svg"></svg>
    <div id="legend"></div>
    <div id="minimapWrap" title="Click minimap to pan"><svg id="minimap" xmlns="http://www.w3.org/2000/svg"></svg></div>
    <div id="metricsPanel"></div>
  </main>
  <aside id="inspector"></aside>
</div>
<div id="paletteMask"><div id="paletteBox"><input id="paletteInput" type="text" placeholder="Jump to domain, file, symbol, or flow..."><div id="paletteList"></div></div></div>
<script id="loup-ir" type="application/json">__LOUP_MAP_JSON__</script>
<script>
__LOUP_APP_JS__
</script>
</body>
</html>
`

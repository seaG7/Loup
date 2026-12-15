package view

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func buildViewTestGraph(t *testing.T) *graph.Graph {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{
			Path: "cmd/app/main.go", Lang: astcore.LangGo, LineCount: 40,
			Imports: []astcore.ImportSpec{{Target: "example.com/v/internal/api"}},
		},
		{
			Path: "internal/api/server.go", Lang: astcore.LangGo, LineCount: 90,
			Imports: []astcore.ImportSpec{{Target: "example.com/v/internal/service"}},
		},
		{
			Path: "internal/service/order.go", Lang: astcore.LangGo, LineCount: 120,
			Imports: []astcore.ImportSpec{{Target: "example.com/v/internal/store"}},
		},
		{
			Path: "internal/store/db.go", Lang: astcore.LangGo, LineCount: 80,
		},
	}
	return graph.Build(dir, files)
}

func TestV3Block3Box2DCompactD2AndGraphQueries(t *testing.T) {
	g := buildViewTestGraph(t)

	// 1. 2D Unicode Box-and-Arrow ASCII (NO_COLOR -> zero ANSI escapes)
	boxOut := Render(g, Options{Format: "ascii", Box2D: true, Color: false, Width: 90})
	if !strings.Contains(boxOut, "╭") || !strings.Contains(boxOut, "╯") {
		t.Fatalf("expected 2D Unicode boxes in Box2D output:\n%s", boxOut)
	}
	if strings.Contains(boxOut, "\x1b[") {
		t.Fatalf("expected zero ANSI codes when Color=false:\n%s", boxOut)
	}

	// 2. Compact LLM mode stays dense without Unicode boxes
	compactOut := Render(g, Options{Format: "ascii", Compact: true})
	if strings.Contains(compactOut, "╭") {
		t.Fatalf("Compact mode must stay dense single-line ASCII:\n%s", compactOut)
	}
	if !strings.Contains(compactOut, "internal/api") {
		t.Fatalf("expected domain names in compact ASCII:\n%s", compactOut)
	}

	// 3. D2 format output
	d2Out := Render(g, Options{Format: "d2"})
	if !strings.Contains(d2Out, "direction: down") || !strings.Contains(d2Out, " -> ") {
		t.Fatalf("expected valid D2 diagram output:\n%s", d2Out)
	}

	// 4. --reaches, --deps-of, --path
	reaches := RenderReaches(g, "internal/store", "ascii")
	if !strings.Contains(reaches, "cmd/app") || !strings.Contains(reaches, "internal/service") {
		t.Fatalf("expected reverse slice reaching internal/store, got:\n%s", reaches)
	}
	depsOf := RenderDepsOf(g, "cmd/app", "ascii")
	if !strings.Contains(depsOf, "internal/store") || !strings.Contains(depsOf, "internal/api") {
		t.Fatalf("expected forward slice from cmd/app, got:\n%s", depsOf)
	}
	spath := RenderShortestPath(g, "cmd/app", "internal/store", "ascii")
	if !strings.Contains(spath, "cmd/app ──▶ internal/api ──▶ internal/service ──▶ internal/store") {
		t.Fatalf("expected exact shortest path, got:\n%s", spath)
	}
}

func TestV3Block3MermaidELKForLargeGraphs(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/big\n\ngo 1.24\n"), 0o644)
	var files []*astcore.FileFacts
	for i := range 14 {
		dom := "internal/m" + string(rune('a'+i))
		var imps []astcore.ImportSpec
		if i > 0 {
			imps = append(imps, astcore.ImportSpec{Target: "example.com/big/internal/m" + string(rune('a'+i-1))})
		}
		files = append(files, &astcore.FileFacts{
			Path: dom + "/f.go", Lang: astcore.LangGo, LineCount: 30, Imports: imps,
		})
	}
	g := graph.Build(dir, files)
	mmdDefault := Render(g, Options{Format: "mermaid", MaxNodes: 30})
	if strings.Contains(mmdDefault, "layout: elk") {
		t.Fatalf("default Mermaid render must omit ELK directive for GitHub/Obsidian portability:\n%s", mmdDefault)
	}
	mmd := Render(g, Options{Format: "mermaid", MaxNodes: 30, UseELK: true})
	if !strings.Contains(mmd, "layout: elk") {
		t.Fatalf("expected opt-in Mermaid v11 ELK directive for >=12 domains:\n%s", mmd)
	}
}

func TestV3Block3RedTeamMermaidD2EscapingAndUnknownPath(t *testing.T) {
	g := buildViewTestGraph(t)

	// P1-3: RenderReaches & RenderDepsOf Mermaid output uses synthetic IDs + sanitized labels
	rMmd := RenderReaches(g, "internal/store", "mermaid")
	if !strings.Contains(rMmd, "n1[\"") || !strings.Contains(rMmd, " --> ") {
		t.Fatalf("expected valid synthetic-ID Mermaid from RenderReaches, got:\n%s", rMmd)
	}
	dMmd := RenderDepsOf(g, "cmd/app", "mermaid")
	if !strings.Contains(dMmd, "```mermaid") || !strings.Contains(dMmd, "n1[\"") {
		t.Fatalf("expected valid Mermaid from RenderDepsOf, got:\n%s", dMmd)
	}

	// P1-5: Unknown domain on --path bogus bogus MUST NOT report a 0-hop path!
	bogus := RenderShortestPath(g, "bogus", "bogus", "ascii")
	if strings.Contains(bogus, "SHORTEST PATH") {
		t.Fatalf("expected unknown domain error for --path bogus bogus, got:\n%s", bogus)
	}
	// Self-path on real domain renders a valid single node in Mermaid
	selfMmd := RenderShortestPath(g, "cmd/app", "cmd/app", "mermaid")
	if !strings.Contains(selfMmd, `n0["cmd/app"]`) {
		t.Fatalf("expected single node Mermaid for self-path, got:\n%s", selfMmd)
	}

	// P1-7: Backticks & backslashes escaped in sanitizeMermaidLabel
	san := sanitizeMermaidLabel("pkg/`evil`\\x")
	if strings.Contains(san, "`") || strings.Contains(san, `\`) {
		t.Fatalf("expected backtick and backslash escaped, got %q", san)
	}

	// P1-4: D2 escapes $ interpolation & emits root/foundation edges
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/d2\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{Path: "internal/${id}/page.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/d2/internal/core"}}},
		{Path: "internal/core/c.go", Lang: astcore.LangGo},
	}
	dg := graph.Build(dir, files)
	d2Out := Render(dg, Options{Format: "d2"})
	if !strings.Contains(d2Out, `\$`) {
		t.Fatalf("expected $ escaped in D2 output, got:\n%s", d2Out)
	}
}

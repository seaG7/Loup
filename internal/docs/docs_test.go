package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestGenerateAIContextNilSafeExcludesTestsAndCheckFreshness(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	files := []*astcore.FileFacts{
		nil, // MUST NOT panic!
		{
			Path:   "internal/api/server.go",
			Lang:   astcore.LangGo,
			Routes: []astcore.RouteDecl{{Method: "GET", Path: "/v1/health", Line: 10}},
			Symbols: []astcore.SymbolDecl{
				{Name: "StartServer", Exported: true, Signature: "func StartServer() error"},
			},
		},
		{
			Path:   "internal/api/server_test.go",
			Lang:   astcore.LangGo,
			Routes: []astcore.RouteDecl{{Method: "GET", Path: "/mock-only", Line: 5}},
			Symbols: []astcore.SymbolDecl{
				{Name: "TestStartServer", Exported: true},
			},
		},
	}

	g := graph.Build(dir, files)
	aiMap, _ := GenerateAIContext(g, files, 1800)
	if strings.Contains(aiMap, "/mock-only") || strings.Contains(aiMap, "TestStartServer") {
		t.Fatalf("test routes/symbols leaked into AI context map:\n%s", aiMap)
	}
	if !strings.Contains(aiMap, "/v1/health") || !strings.Contains(aiMap, "loup ctx") {
		t.Fatalf("prod routes or on-demand ctx pointer missing from AI context map:\n%s", aiMap)
	}
	if strings.Contains(aiMap, "StartServer") {
		t.Fatalf("Wave 12: upfront symbol dump MUST be omitted from REPO_MAP (pulled via loup ctx instead):\n%s", aiMap)
	}

	// Existing OVERVIEW.md WITHOUT closing marker MUST NEVER be wiped!
	ovPath := filepath.Join(dir, "docs", "loup", "OVERVIEW.md")
	if err := os.MkdirAll(filepath.Dir(ovPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ovPath, []byte("# Handcrafted Overview\nImportant human notes.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateAll(dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n"); err != nil {
		t.Fatalf("UpdateAll failed: %v", err)
	}
	raw, _ := os.ReadFile(ovPath)
	if !strings.Contains(string(raw), "Important human notes.") {
		t.Fatalf("UpdateAll wiped human OVERVIEW.md when markers were missing!")
	}
	// CheckFreshness right after UpdateAll MUST report 0 stale files!
	if stale := CheckFreshness(dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n"); len(stale) != 0 {
		t.Fatalf("expected 0 stale files immediately after UpdateAll, got %v", stale)
	}
}

func TestWave3PageRankContextBudgetAndEnrichedDocs(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()

	// Core module imported by 3 alphabetical `apps/a*` modules -> core MUST rank #1 by PageRank!
	files := []*astcore.FileFacts{
		{
			Path:      "pkg/core/engine.go",
			Lang:      astcore.LangGo,
			LineCount: 85,
			Symbols: []astcore.SymbolDecl{
				{Name: "Engine", Kind: "struct", Exported: true, Signature: "type Engine struct { Name string }", StartLine: 10, EndLine: 14},
				{Name: "Run", Kind: "func", Exported: true, Signature: "func Run() error", StartLine: 16, EndLine: 30},
			},
			EnvKeys: []string{"CORE_TOKEN"},
		},
		{
			Path:      "pkg/core/engine_test.go",
			Lang:      astcore.LangGo,
			LineCount: 40,
			Symbols:   []astcore.SymbolDecl{{Name: "TestRun", Kind: "func", Exported: true, StartLine: 5, EndLine: 15}},
		},
		{
			Path:      "cmd/cli/internal_only.go",
			Lang:      astcore.LangGo,
			LineCount: 50,
			Imports:   []astcore.ImportSpec{{Target: "example.com/mod/pkg/core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "runMain", Kind: "func", Exported: false, Signature: "func runMain() int", StartLine: 8, EndLine: 24}},
		},
		{
			Path:      "apps/aaa/main.go",
			Lang:      astcore.LangGo,
			LineCount: 20,
			Imports:   []astcore.ImportSpec{{Target: "example.com/mod/pkg/core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "StartA", Kind: "func", Exported: true, StartLine: 5, EndLine: 12}},
		},
		{
			Path:      "apps/aab/main.go",
			Lang:      astcore.LangGo,
			LineCount: 20,
			Imports:   []astcore.ImportSpec{{Target: "example.com/mod/pkg/core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "StartB", Kind: "func", Exported: true, StartLine: 5, EndLine: 12}},
		},
		{
			Path:      "migrations/001.sql",
			Lang:      astcore.LangSQL,
			LineCount: 10,
			Tables:    []astcore.TableDecl{{Name: "orders", Columns: []string{"id UUID", "total INT"}, Line: 1}},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/mod\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g := graph.Build(dir, files)

	// 1. REPO_MAP ranks `pkg/core` BEFORE `apps/aaa` even though alphabetically `apps/aaa` is first!
	enrich := DocsEnrichment{
		Commands:        []string{"go test ./..."},
		ActiveRules:     []string{"`dag-core` (boundary_deny, blocker)"},
		Hotspots:        []string{"rework `pkg/core`: 40% rewritten within 14d"},
		MetricsMarkdown: "# Metrics\n| Metric | Trend |\n| :--- | :---: |\n| Rework | `▁▄█` |\n",
	}
	aiMap, _ := GenerateAIContextWithEnrichment(g, files, 1800, enrich)
	idxCore := strings.Index(aiMap, "`pkg/core`")
	idxAppA := strings.Index(aiMap, "`apps/aaa`")
	if idxCore < 0 || idxAppA < 0 || idxCore > idxAppA {
		t.Fatalf("expected pkg/core ranked ahead of apps/aaa by PageRank:\n%s", aiMap)
	}
	if !strings.Contains(aiMap, "go test ./...") || !strings.Contains(aiMap, "loup ctx") || !strings.Contains(aiMap, "dag-core") {
		t.Fatalf("missing Wave 12 enrichments in REPO_MAP:\n%s", aiMap)
	}

	// 2. 1-shot loup ctx: line ranges, paired tests, outgoing imports, non-exported fallback, SQL table match & --budget!
	ctxCore := ContextSliceWithOptions(dir, g, files, []string{"pkg/core/engine_test.go"}, "pkg/core/engine.go", ContextOptions{BudgetTokens: 2000})
	if !strings.Contains(ctxCore, "L10-14") || !strings.Contains(ctxCore, "type Engine struct { Name string }") ||
		!strings.Contains(ctxCore, "[Paired Tests] pkg/core/engine_test.go") || !strings.Contains(ctxCore, "env: CORE_TOKEN") {
		t.Fatalf("missing 1-shot context fields:\n%s", ctxCore)
	}
	ctxPrivate := ContextSliceWithOptions(dir, g, files, nil, "cmd/cli/internal_only.go", ContextOptions{BudgetTokens: 2000})
	if !strings.Contains(ctxPrivate, "internal [fn L8-24]: func runMain() int") || !strings.Contains(ctxPrivate, "[Outgoing Imports] pkg/core/engine.go") {
		t.Fatalf("non-exported fallback or outgoing imports failed:\n%s", ctxPrivate)
	}
	ctxTable := ContextSliceWithOptions(dir, g, files, nil, "orders", ContextOptions{BudgetTokens: 2000})
	if !strings.Contains(ctxTable, "table orders (L1): id UUID, total INT") {
		t.Fatalf("SQL table ctx lookup failed:\n%s", ctxTable)
	}

	// 3. Wave 12: UpdateAllWithEnrichment NEVER writes personal local METRICS.md into Git; UpdateToDir DOES write it ephemerally!
	res, err := UpdateAllWithEnrichment(dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n", enrich)
	if err != nil {
		t.Fatalf("UpdateAllWithEnrichment failed: %v", err)
	}
	if strings.Contains(strings.Join(res.FilesWritten, ","), "METRICS.md") {
		t.Fatalf("Wave 12: UpdateAllWithEnrichment MUST NOT commit personal METRICS.md to Git, got %v", res.FilesWritten)
	}
	ephemDir := filepath.Join(dir, ".ephem-docs")
	eRes, err := UpdateToDir(ephemDir, dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n", enrich)
	if err != nil {
		t.Fatalf("UpdateToDir failed: %v", err)
	}
	if !strings.Contains(strings.Join(eRes.FilesWritten, ","), "METRICS.md") {
		t.Fatalf("expected UpdateToDir to include METRICS.md in ephemeral cache, got %v", eRes.FilesWritten)
	}
	// ResolveOutputMode: defaults to ephemeral on fresh repo, preserves committed when tracked docs exist.
	freshDir := t.TempDir()
	if m := ResolveOutputMode(freshDir, config.Config{}); m != "ephemeral" {
		t.Fatalf("expected fresh repo ResolveOutputMode=ephemeral, got %q", m)
	}
	if m := ResolveOutputMode(dir, config.Config{}); m != "committed" {
		t.Fatalf("expected repo with tracked docs to preserve committed mode, got %q", m)
	}

	// 4. Wave 6: loup ctx v2 concept search (BM25) + inline active KB note + [[backlinks]] + [ADR] tag + --no-inline-kb!
	notes := []model.KBNote{
		{
			ID:           "engine-invariant",
			File:         "docs/kb/engine-invariant.md",
			Title:        "Engine Execution Invariant",
			Summary:      "Engine.Run must remain idempotent across retries.",
			Status:       "active",
			AppliesPaths: []string{"pkg/core/**"},
			Tags:         []string{"core", "idempotency"},
			Backlinks:    []string{"adr-001"},
			Body:         "Never mutate global state inside Engine.Run.",
			TokenCount:   25,
		},
	}
	ctxWithKB := ContextSliceMulti(dir, g, files, []string{"pkg/core/engine_test.go"}, ContextOptions{
		BudgetTokens: 2000,
		Targets:      []string{"idempotency retries"},
		Notes:        notes,
	})
	if !strings.Contains(ctxWithKB, "[KB Note] Engine Execution Invariant") ||
		!strings.Contains(ctxWithKB, "Backlinks: [[adr-001]]") ||
		!strings.Contains(ctxWithKB, "pkg/core/engine.go") {
		t.Fatalf("Wave 6 BM25 + inline KB + anchored code lookup failed:\n%s", ctxWithKB)
	}
	ctxNoInline := ContextSliceMulti(dir, g, files, nil, ContextOptions{
		BudgetTokens: 2000,
		Targets:      []string{"pkg/core/engine.go"},
		Notes:        notes,
		NoInlineKB:   true,
	})
	if strings.Contains(ctxNoInline, "Never mutate global state") || !strings.Contains(ctxNoInline, "[Related KB Notes]") {
		t.Fatalf("--no-inline-kb should show pointers only, got:\n%s", ctxNoInline)
	}
	dataRaw, _ := os.ReadFile(filepath.Join(dir, "docs", "loup", "DATA.md"))
	if !strings.Contains(string(dataRaw), "id UUID") || !strings.Contains(string(dataRaw), "CORE_TOKEN") {
		t.Fatalf("DATA.md missing columns or env keys:\n%s", string(dataRaw))
	}
	if stale := CheckFreshnessWithEnrichment(dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n", enrich); len(stale) != 0 {
		t.Fatalf("expected 0 stale docs after UpdateAllWithEnrichment, got %v", stale)
	}

	// 4. Wave 3 Red-Team regressions:
	//    - Volatile hotspots stripped during CheckFreshness so CI shallow clone (empty Hotspots) STILL passes!
	enrichCI := DocsEnrichment{Commands: enrich.Commands, ActiveRules: enrich.ActiveRules}
	if stale := CheckFreshnessWithEnrichment(dir, cfg, g, files, nil, "```mermaid\nflowchart TD\n```\n", enrichCI); len(stale) != 0 {
		t.Fatalf("CheckFreshness flaked when CI had no volatile git hotspots: %v", stale)
	}
	//    - `./` and `.\` prefix paths work in loup ctx!
	ctxRel := ContextSliceWithOptions(dir, g, files, nil, `.\pkg\core\engine.go`, ContextOptions{BudgetTokens: 2000})
	if !strings.Contains(ctxRel, "type Engine struct") {
		t.Fatalf("expected .\\path to match in loup ctx:\n%s", ctxRel)
	}
	//    - >8 SQL columns MUST NOT mutate caller's FileFacts backing array!
	manyCols := []string{"c1 INT", "c2 INT", "c3 INT", "c4 INT", "c5 INT", "c6 INT", "c7 INT", "c8 INT", "c9 INT", "c10 INT"}
	bigTableFile := &astcore.FileFacts{
		Path:   "migrations/002.sql",
		Lang:   astcore.LangSQL,
		Tables: []astcore.TableDecl{{Name: "wide", Columns: manyCols, Line: 1}},
	}
	_ = ContextSliceWithOptions(dir, g, append(files, bigTableFile), nil, "wide", ContextOptions{BudgetTokens: 2000})
	if bigTableFile.Tables[0].Columns[8] != "c9 INT" {
		t.Fatalf("ContextSlice mutated caller FileFacts.Tables.Columns in place! got %q", bigTableFile.Tables[0].Columns[8])
	}
}

func TestWave12AuditContextFilesDetectsBloatStaleAndRedundantProse(t *testing.T) {
	dir := t.TempDir()
	// Create AGENTS.md with stale path, redundant prose duplicating a boundary rule, and token bloat.
	var bloat strings.Builder
	bloat.WriteString("# Agent Guide\n\n## Layer Rules\n- Enforced rule `no-ui-db`: never import internal/db from internal/ui.\n- See `internal/oldpkg/ghost.go` for setup.\n")
	for i := 0; i < 65; i++ {
		bloat.WriteString("- Keep functions clean and documented with explicit error handling and clear naming conventions.\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(bloat.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	activeRules := []model.RuleSpec{
		{ID: "no-ui-db", Kind: model.RuleBoundaryDeny},
	}
	rep := AuditContextFiles(dir, graph.Build(dir, nil), activeRules)
	if rep.Passed {
		t.Fatalf("expected AuditContextFiles to flag bloat, stale path, and redundant prose")
	}
	kinds := make(map[string]bool)
	for _, it := range rep.Issues {
		kinds[it.Kind] = true
	}
	for _, want := range []string{"bloat_tokens", "bloat_directives", "stale_path", "redundant_prose"} {
		if !kinds[want] {
			t.Errorf("missing expected audit issue kind %q in %+v", want, rep.Issues)
		}
	}
}

func TestLoadDocsOnDemandDedupsMirroredAgentRules(t *testing.T) {
	dir := t.TempDir()
	body := "---\ndescription: Coding standards\n---\n\n# Coding Standards\n- Never swallow errors.\n"
	for _, rel := range []string{".claude/rules/25-coding-standards.md", ".agents/rules/25-coding-standards.md"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	notes, _ := loadDocsOnDemand(dir, []string{".agents/rules/25-coding-standards.md", ".claude/rules/25-coding-standards.md"}, []string{"docs/kb"})
	if len(notes) != 1 {
		t.Fatalf("expected 1 deduplicated rule note, got %d: %+v", len(notes), notes)
	}
	if notes[0].File != ".claude/rules/25-coding-standards.md" {
		t.Fatalf("expected canonical .claude/rules/ winner, got %q", notes[0].File)
	}
}

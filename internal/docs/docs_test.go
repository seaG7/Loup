package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave3ContextBudgetAndOnDemandRetrieval(t *testing.T) {
	dir := t.TempDir()

	// Core module imported by 3 alphabetical `apps/a*` modules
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

	// 1. 1-shot loup ctx: line ranges, paired tests, outgoing imports, non-exported fallback, SQL table match & --budget!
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

	// 2. Wave 6: loup ctx v2 concept search (BM25) + inline active KB note + [[backlinks]] + [ADR] tag + --no-inline-kb!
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

	// 3. `./` and `.\` prefix paths work in loup ctx, and >8 SQL columns MUST NOT mutate caller's slice!
	ctxRel := ContextSliceWithOptions(dir, g, files, nil, `.\pkg\core\engine.go`, ContextOptions{BudgetTokens: 2000})
	if !strings.Contains(ctxRel, "type Engine struct") {
		t.Fatalf("expected .\\path to match in loup ctx:\n%s", ctxRel)
	}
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

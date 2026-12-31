package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave45_GoGLRGatingAndUint32Hirschberg(t *testing.T) {
	raw := map[string][]byte{
		"pkg/svc.go":  []byte("package pkg\nfunc F() error { return nil }\n"),
		"web/app.ts":  []byte("export function f() { try { run() } catch (e) {} }\n"),
		"api/app.py":  []byte("def f():\n    try:\n        run()\n    except Exception:\n        pass\n"),
	}

	// Without Go ast_pattern rules: `.go` is skipped (0 GLR cost!), while `.ts` and `.py` are parsed!
	cstsNoGo := parseChangedCSTsForRules(raw, nil, false)
	defer releaseCSTMap(cstsNoGo)
	if _, ok := cstsNoGo["pkg/svc.go"]; ok {
		t.Fatalf("expected .go GLR parsing to be skipped when no Go ast_pattern rule is active")
	}
	if _, ok := cstsNoGo["web/app.ts"]; !ok {
		t.Fatalf("expected .ts CST to be parsed")
	}
	if _, ok := cstsNoGo["api/app.py"]; !ok {
		t.Fatalf("expected .py CST to be parsed")
	}

	// With an active Go ast_pattern rule: `.go` MUST be parsed!
	goRules := []model.RuleSpec{{ID: "no-panic", Kind: model.RuleASTPattern, Lang: "go", Pattern: "panic($X)"}}
	cstsWithGo := parseChangedCSTsForRules(raw, goRules, false)
	defer releaseCSTMap(cstsWithGo)
	if _, ok := cstsWithGo["pkg/svc.go"]; !ok {
		t.Fatalf("expected .go CST to be parsed when a Go ast_pattern rule is active")
	}

	// Exact added/removed line counts from uint32-interned diffAddedAndRemovedLinesWithCounts.
	base := "line1\nline2\nline3\nline4\n"
	head := "line1\nline2_mod\nline3\nline4\nline5\n"
	added, removed, rawAdd, rawRem, exact := diffAddedAndRemovedLinesWithCounts(base, head)
	if !exact || rawAdd != 2 || rawRem != 1 {
		t.Fatalf("expected exact=true rawAdd=2 rawRem=1, got exact=%v rawAdd=%d rawRem=%d", exact, rawAdd, rawRem)
	}
	if added[2] != "line2_mod" || added[5] != "line5" {
		t.Fatalf("unexpected added map: %+v", added)
	}
	if len(removed) == 0 {
		t.Fatalf("expected non-empty removed adjacency markers")
	}
	// Trailing-newline exactness: adding a 2-line file ending in `\n` must count 2 (not 3).
	_, _, addNew, remNew, exNew := diffAddedAndRemovedLinesWithCounts("", "a\nb\n")
	if !exNew || addNew != 2 || remNew != 0 {
		t.Fatalf("expected exact=true addNew=2 remNew=0, got exact=%v add=%d rem=%d", exNew, addNew, remNew)
	}
}

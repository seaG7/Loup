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

func TestCycle2Wave9TaskKBSpecificityAndSkillAudit(t *testing.T) {
	// 1. isSpecificKBScope rejects broad globs (`*`, `**`, `./internal/**`, `src/**`) and accepts exact files & >=2 literal segments
	for _, tc := range []struct {
		scope string
		want  bool
	}{
		{"*", false},
		{"**", false},
		{"internal/**", false},
		{"./internal/**", false},
		{"src/*", false},
		{"main.go", true},
		{"loup.toml", true},
		{"internal/auth/**", true},
		{"internal/verify/engine.go", true},
	} {
		if got := isSpecificKBScope(tc.scope); got != tc.want {
			t.Errorf("isSpecificKBScope(%q) = %v, want %v", tc.scope, got, tc.want)
		}
	}

	// 2. Direct g.DocsForFile deduplication prevents a broad note from outranking a file-specific note across 6 matched files
	files := []*astcore.FileFacts{
		{Path: "internal/auth/token.go", Lang: astcore.LangGo, Symbols: []astcore.SymbolDecl{{Name: "VerifyToken", Kind: "func", Exported: true, StartLine: 1, EndLine: 5}}},
		{Path: "internal/auth/session.go", Lang: astcore.LangGo},
		{Path: "internal/auth/jwt.go", Lang: astcore.LangGo},
		{Path: "internal/billing/pay.go", Lang: astcore.LangGo},
		{Path: "internal/orders/order.go", Lang: astcore.LangGo},
		{Path: "internal/users/user.go", Lang: astcore.LangGo},
	}
	notes := []model.KBNote{
		{ID: "broad", Title: "Broad Internal Note", File: "docs/kb/broad.md", Status: "active", AppliesPaths: []string{"internal/**"}, Summary: "broad"},
		{ID: "specific", Title: "Token Specific Note", File: "docs/kb/token.md", Status: "active", AppliesPaths: []string{"internal/auth/token.go"}, Summary: "specific"},
	}
	g := graph.Build("", files)
	g.AttachDocs(nil, notes)
	matchedPaths := []string{
		"internal/auth/token.go", "internal/auth/session.go", "internal/auth/jwt.go",
		"internal/billing/pay.go", "internal/orders/order.go", "internal/users/user.go",
	}
	ranked := selectRelevantKBNotes(g, notes, nil, files, matchedPaths, nil)
	if len(ranked) < 2 || ranked[0].ID != "specific" {
		t.Fatalf("expected file-specific KB note to outrank broad internal/** note, got %+v", ranked)
	}

	// 3. AuditContextFiles reports SKILL.md token weight transparently in rep.Files and TotalTokens!
	dir := t.TempDir()
	skillPath := filepath.Join(dir, ".agents", "skills", "loup", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte("---\nname: loup\n---\n- Use `loup ctx --impact`\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := AuditContextFiles(dir, nil, nil)
	foundSkill := false
	for _, f := range rep.Files {
		if strings.HasSuffix(f.File, "SKILL.md") && f.Tokens > 0 {
			foundSkill = true
		}
	}
	if !foundSkill || rep.TotalTokens == 0 {
		t.Fatalf("expected SKILL.md reported in AuditContextFiles rep.Files & TotalTokens, got %+v", rep)
	}
}

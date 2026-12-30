package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/model"
)

func TestCheckKBIntegrityLinksSymbolsWikilinksAndAdvisoryOnlySigChange(t *testing.T) {
	files := []*astcore.FileFacts{
		{
			Path: "internal/auth/token.go",
			Lang: astcore.LangGo,
			Symbols: []astcore.SymbolDecl{
				{Name: "RotateRefreshToken", Kind: "func", Exported: true, Signature: "func RotateRefreshToken(ctx context.Context, id string) error"},
			},
		},
	}
	pairs := []FilePair{
		{
			Path: "internal/auth/token.go",
			Base: &astcore.FileFacts{
				Path: "internal/auth/token.go",
				Symbols: []astcore.SymbolDecl{
					{Name: "RotateRefreshToken", Kind: "func", Exported: true, Signature: "func RotateRefreshToken(id string) error"},
				},
			},
			Head: files[0],
		},
	}
	workingFiles := []string{"internal/auth/token.go", "docs/kb/good.md", "docs/kb/broken.md", "docs/adr/adr-001.md"}

	notes := []model.KBNote{
		{
			ID:              "good",
			File:            "docs/kb/good.md",
			Status:          "active",
			ExplicitApplies: true,
			AppliesPaths:    []string{"internal/auth/**"},
			AppliesSyms:     []string{"internal/auth/token.go#RotateRefreshToken"},
			Links:           []string{"adr-001"},
		},
		{
			ID:              "broken",
			File:            "docs/kb/broken.md",
			Status:          "active",
			ExplicitApplies: true,
			AppliesPaths:    []string{"internal/ghost/**"},
			AppliesSyms:     []string{"internal/auth/token.go#DeletedHelper"},
			Links:           []string{"nonexistent-note"},
		},
		{
			// Archival ADR with stale path/symbol/wikilink MUST NEVER fail CI!
			ID:           "adr-001",
			File:         "docs/adr/adr-001.md",
			Status:       "archival",
			AppliesPaths: []string{"legacy/removed/**"},
			AppliesSyms:  []string{"legacy/old.go#Gone"},
			Links:        []string{"old-link"},
		},
	}

	findings := CheckKBIntegrity(notes, files, workingFiles, pairs)
	byRule := make(map[string]model.Finding)
	for _, f := range findings {
		if f.File == "docs/adr/adr-001.md" {
			t.Fatalf("archival ADR note MUST NOT emit findings: %+v", f)
		}
		byRule[f.RuleID] = f
	}

	for _, wantBlocker := range []string{"KB_BROKEN_PATH_LINK", "KB_BROKEN_SYMBOL_LINK", "KB_BROKEN_WIKILINK"} {
		f, ok := byRule[wantBlocker]
		if !ok || f.Severity != model.SevBlocker {
			t.Fatalf("expected blocker %s, got %+v (all=%+v)", wantBlocker, f, findings)
		}
	}
	sigF, ok := byRule["KB_SIGNATURE_CHANGED"]
	if !ok || sigF.Severity != model.SevAdvisory || !sigF.AdvisoryOnly {
		t.Fatalf("expected AdvisoryOnly KB_SIGNATURE_CHANGED, got %+v", sigF)
	}

	// Under verify.mode = "strict", KB_SIGNATURE_CHANGED MUST STAY Advisory (NEVER promoted to Blocker)!
	strictCfg := config.Default()
	strictCfg.Verify.Mode = "strict"
	final := FinalizeFindings(findings, pairs, Options{Config: strictCfg})
	for _, f := range final {
		if f.RuleID == "KB_SIGNATURE_CHANGED" && f.Severity != model.SevAdvisory {
			t.Fatalf("KB_SIGNATURE_CHANGED was wrongly promoted to %s under strict mode!", f.Severity)
		}
	}
}

func TestExtractRemovedCLIFlagsDiffDelta(t *testing.T) {
	base := []byte(`func parse() { flag.Bool("legacy-mode", false, "old"); flag.Bool("keep-me", false, "keep") }`)
	head := []byte(`func parse() { flag.Bool("keep-me", false, "keep") }`)
	removed := extractRemovedCLIFlags(base, head)
	if len(removed) != 1 || removed[0] != "--legacy-mode" {
		t.Fatalf("expected [--legacy-mode], got %v", removed)
	}
}

func TestWave6RedTeamKBSymbolStrictnessAndYAMLParseError(t *testing.T) {
	// 1. Deleted `Token` MUST NOT falsely match `func Parse(t TokenStore)` via substring!
	ff := &astcore.FileFacts{
		Path: "internal/auth/store.go",
		Symbols: []astcore.SymbolDecl{
			{Name: "Parse", Kind: "func", Signature: "func Parse(t TokenStore) error", Exported: true},
			{Name: "Store.Close", Kind: "method", Signature: "func (s *Store) Close(ctx context.Context) error", Exported: true},
		},
	}
	if symbolExistsInFacts(ff, "Token") {
		t.Fatalf("substring false negative: missing symbol Token matched Parse(t TokenStore)")
	}
	if symbolExistsInFacts(ff, "Other.Close") {
		t.Fatalf("qualified Other.Close must NOT match Store.Close")
	}
	if !symbolExistsInFacts(ff, "Store.Close") || !symbolExistsInFacts(ff, "Close") {
		t.Fatalf("expected Store.Close and unqualified Close to match Go receiver method Store.Close")
	}

	// 2. Unqualified Go method signature change detection (`Close` matches `Store.Close`)
	baseFF := &astcore.FileFacts{
		Path: "internal/auth/store.go",
		Symbols: []astcore.SymbolDecl{
			{Name: "Store.Close", Kind: "method", Signature: "func (s *Store) Close() error", Exported: true},
		},
	}
	if !kbSymbolSignatureChanged(baseFF, ff, "Close") {
		t.Fatalf("expected unqualified Go method signature change on Close -> Store.Close to be detected")
	}

	// 3. Zero-config note with ExplicitApplies=false mentioning `application/json` MUST NOT emit KB_BROKEN_PATH_LINK;
	//    malformed YAML note MUST emit KB_YAML_PARSE_ERROR!
	fs := CheckKBIntegrity([]model.KBNote{
		{ID: "hdr", File: "docs/kb/hdr.md", Status: "active", ExplicitApplies: false, AppliesPaths: []string{"application/json"}},
		{ID: "bad", File: "docs/kb/bad.md", Status: "active", ParseError: "malformed YAML"},
	}, nil, []string{"docs/kb/hdr.md", "docs/kb/bad.md"}, nil)
	if len(fs) != 1 || fs[0].RuleID != "KB_YAML_PARSE_ERROR" {
		t.Fatalf("expected ONLY KB_YAML_PARSE_ERROR (0 FP on application/json), got %+v", fs)
	}
}

func TestSpec16_NativeAgentRulesScalarScopeAndDefensiveGlobs(t *testing.T) {
	// 1. `.claude/rules/*.md` with plain-string `scope: all TypeScript...` MUST parse without KB_YAML_PARSE_ERROR!
	claudeRaw := []byte("---\ndescription: Coding standards\nscope: all TypeScript, React, NestJS, and tooling code\n---\n# Standards\n")
	n1, ok := docindex.ParseKBNote(".claude/rules/25-coding-standards.md", claudeRaw, nil)
	if !ok || n1.ParseError != "" {
		t.Fatalf("expected .claude/rules scalar scope to parse cleanly, got ok=%v err=%q", ok, n1.ParseError)
	}
	// 2. `.cursor/rules/*.mdc` with defensive globs (`**/__tests__/**/*.ts`, `vitest.setup.ts`) MUST NOT emit KB_BROKEN_PATH_LINK!
	ocRaw := []byte("---\ndescription: Test discipline\nglobs:\n  - '**/*.test.ts'\n  - '**/__tests__/**/*.ts'\n  - 'vitest.setup.ts'\n---\n# Tests\n")
	n2, ok := docindex.ParseKBNote(".cursor/rules/31-test-discipline.mdc", ocRaw, nil)
	if !ok || n2.ParseError != "" {
		t.Fatalf("expected .cursor/rules globs to parse cleanly, got ok=%v err=%q", ok, n2.ParseError)
	}
	// Verify foreign `.opencode/rules/` is no longer treated as a project KB path.
	if docindex.IsKBPath(".opencode/rules/11-chat.md", nil) {
		t.Fatalf("expected .opencode/rules/ excluded from IsKBPath")
	}
	// 3. Mirrored native agent rules (`.claude/rules/` synced to `.agents/rules/`) MUST NOT emit KB_DUPLICATE_ID!
	n3, ok := docindex.ParseKBNote(".agents/rules/25-coding-standards.md", claudeRaw, nil)
	if !ok || n3.ParseError != "" {
		t.Fatalf("expected .agents/rules mirror to parse cleanly, got ok=%v err=%q", ok, n3.ParseError)
	}
	findings := CheckKBIntegrity([]model.KBNote{n1, n2, n3}, nil, []string{"src/app.ts"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 KB findings on native agent rules with scalar scope / defensive globs / mirrored rules, got %+v", findings)
	}
}

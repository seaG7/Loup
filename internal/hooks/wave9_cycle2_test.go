package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestCycle2Wave9AutoWrapMonorepoScriptsAndJITLookup(t *testing.T) {
	// 1. Monorepo scripts: safe test:*/lint:* allowed, mutating/watch/e2e/coverage rejected!
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"test:unit", true},
		{"lint:web", true},
		{"typecheck:api", true},
		{"lint:fix", false},
		{"lint:eslint-fix", false},
		{"test:coverage", false},
		{"test:unit-watch", false},
		{"test:ci-e2e", false},
		{"test:playwright", false},
		{"test:snapshots-update", false},
		{"test:vitest-ui", false},
	} {
		if got := isAllowlistedScriptName(tc.name); got != tc.want {
			t.Errorf("isAllowlistedScriptName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// 2. LookupJITCallersAndSUTs normalizes Windows `.\` paths and rejects ambiguous bare basenames!
	dir := t.TempDir()
	raw := `{"entries":{"internal/auth/token.go":{"deps":["cmd/app/main.go"],"tests":["internal/auth/token_test.go","internal/auth/index.test.ts"]},"internal/billing/pay.go":{"deps":["cmd/billing/main.go"],"tests":["internal/billing/index.test.ts"]}}}`
	if err := os.WriteFile(filepath.Join(dir, jitIndexFileName), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	callers, suts := LookupJITCallersAndSUTs(dir, []string{`.\internal\auth\token_test.go`})
	if len(suts) != 1 || suts[0] != "internal/auth/token.go" || len(callers) != 1 || callers[0] != "cmd/app/main.go" {
		t.Fatalf("Windows backslash test->SUT resolution failed: callers=%v suts=%v", callers, suts)
	}
	// Ambiguous bare basename `index.test.ts` matches 2 different test files -> MUST return empty!
	c2, s2 := LookupJITCallersAndSUTs(dir, []string{"index.test.ts"})
	if len(c2) != 0 || len(s2) != 0 {
		t.Fatalf("ambiguous bare basename index.test.ts should not fan out, got callers=%v suts=%v", c2, s2)
	}

	// 3. WriteJITIndex reads schema_version=2 analytics-cache.json and preserves healthy leaf files with CoChange!
	cacheDir := t.TempDir()
	type csRec struct {
		Files []string `json:"Files"`
	}
	var commits []csRec
	for range 5 {
		commits = append(commits, csRec{Files: []string{"internal/a/leaf_a.go", "internal/b/leaf_b.go"}})
	}
	for range 12 {
		commits = append(commits, csRec{Files: []string{"internal/c/other1.go", "internal/c/other2.go"}})
	}
	acBytes, _ := json.Marshal(map[string]any{
		"schema_version": 2,
		"changesets":     map[string]any{"300": commits},
	})
	if err := os.WriteFile(filepath.Join(cacheDir, "analytics-cache.json"), acBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	leafFiles := []*astcore.FileFacts{
		{Path: "internal/a/leaf_a.go", Lang: astcore.LangGo},
		{Path: "internal/b/leaf_b.go", Lang: astcore.LangGo},
	}
	g := graph.Build("", leafFiles)
	if err := WriteJITIndex(cacheDir, g, leafFiles, nil); err != nil {
		t.Fatalf("WriteJITIndex failed: %v", err)
	}
	ent, ok := LookupJITIndex(cacheDir, "internal/a/leaf_a.go")
	if !ok || !strings.Contains(ent.CoChange, "internal/b/leaf_b.go") {
		t.Fatalf("expected healthy leaf file to get precomputed CoChange from schema_version=2 cache, got ok=%v ent=%+v", ok, ent)
	}

	// 4. Broad KB & wildcard memory scopes rejected from PreToolUse JIT!
	for _, bad := range []string{"*", "**", "./internal/**", ".", "./.", "./internal"} {
		if isJITSpecificKBGlob(bad) {
			t.Errorf("isJITSpecificKBGlob(%q) = true, want false", bad)
		}
	}
	for _, badMem := range []string{"*", "**", "**/*", "**/*.go", "*.go"} {
		if isJITSpecificMemoryScope(badMem) {
			t.Errorf("isJITSpecificMemoryScope(%q) = true, want false", badMem)
		}
	}
	if !isJITSpecificMemoryScope("pkg/**") || !isJITSpecificKBGlob("internal/auth/**") || !isJITSpecificKBGlob("main.go") {
		t.Errorf("expected specific scopes to remain allowed in PreToolUse JIT")
	}
}

package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditContextFilesWave19StalePathZeroFP(t *testing.T) {
	tmp := t.TempDir()
	mustMk := func(rel string) {
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("export const x = 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustMk("packages/domain/index.ts")
	mustMk("packages/config/index.ts")
	mustMk("apps/admin/src/nav-config.ts")
	mustMk("apps/admin/src/api.ts")

	// Include scoped npm pkg, git rev range, MIME type, bare 2-segment API route, and valid brace globs
	agentsMD := `# Project Rules
- Workspace pkg ` + "`@myorg/domain`" + ` lives in ` + "`packages/{domain,config}`" + `.
- Admin navigation uses ` + "`apps/admin/src/{nav-config,api}.ts`" + `.
- Compare against ` + "`origin/main`" + ` or ` + "`main..HEAD`" + ` and send ` + "`application/json`" + `.
- Endpoint ` + "`recipient/lookup`" + ` returns JSON.
`
	if err := os.WriteFile(filepath.Join(tmp, "AGENTS.md"), []byte(agentsMD), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := AuditContextFiles(tmp, nil, nil)
	for _, it := range rep.Issues {
		if it.Kind == "stale_path" {
			t.Fatalf("unexpected false stale_path: %+v", it)
		}
	}

	// Now verify a genuinely missing brace member IS caught with the expanded concrete path!
	agentsBad := "# Rules\n- Missing `packages/{domain,ghost}`\n"
	if err := os.WriteFile(filepath.Join(tmp, "AGENTS.md"), []byte(agentsBad), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2 := AuditContextFiles(tmp, nil, nil)
	foundGhost := false
	for _, it := range rep2.Issues {
		if it.Kind == "stale_path" && strings.Contains(it.Message, "packages/ghost") {
			foundGhost = true
		}
	}
	if !foundGhost {
		t.Fatalf("expected stale_path for missing expanded brace member packages/ghost, got %+v", rep2.Issues)
	}
}

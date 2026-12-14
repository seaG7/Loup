package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestUniversalPolyglotGraphResolution(t *testing.T) {
	dir := t.TempDir()

	// Setup tsconfig.json with JSONC trailing commas (`@/*` -> `web/src/*`), Cargo.toml crate, and go.work!
	_ = os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(`{
  // comment
  "compilerOptions": {
    "baseUrl": ".",
    "paths": { "@/*": ["./web/src/*"], },
  },
}`), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "crates", "core-auth"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "crates", "core-auth", "Cargo.toml"), []byte("[package]\nname = \"core-auth\"\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "svc"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "svc", "go.mod"), []byte("module example.com/svc\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "go.work"), []byte("go 1.24\n\nuse (\n\t./svc\n)\n"), 0o644)

	files := []*astcore.FileFacts{
		// 1. Java
		{Path: "src/main/java/com/acme/pay/BillingService.java", Lang: "java"},
		{Path: "src/main/java/com/acme/api/OrderController.java", Lang: "java", Imports: []astcore.ImportSpec{{Target: "com.acme.pay.BillingService"}}},
		// 2. Rust (crate:: + workspace crate)
		{Path: "crates/core-auth/src/lib.rs", Lang: astcore.LangRust},
		{Path: "crates/core-auth/src/token.rs", Lang: astcore.LangRust},
		{Path: "crates/core-auth/src/verify.rs", Lang: astcore.LangRust, Imports: []astcore.ImportSpec{{Target: "crate::token::Sign"}}},
		{Path: "crates/api/src/main.rs", Lang: astcore.LangRust, Imports: []astcore.ImportSpec{{Target: "core_auth::token"}}},
		// 3. TypeScript tsconfig @/* path alias
		{Path: "web/src/lib/api.ts", Lang: astcore.LangTypeScript},
		{Path: "web/src/pages/home.tsx", Lang: astcore.LangTSX, Imports: []astcore.ImportSpec{{Target: "@/lib/api"}}},
		// 4. Go go.work nested module
		{Path: "svc/pkg/db/db.go", Lang: astcore.LangGo},
		{Path: "svc/cmd/main.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/svc/pkg/db"}}},
		// 5. Python empty import (NO PANIC!) + src/ layout + from . import
		{Path: "src/billing/calc.py", Lang: astcore.LangPython},
		{Path: "src/billing/api.py", Lang: astcore.LangPython, Imports: []astcore.ImportSpec{{Target: ""}, {Target: ". import calc"}}},
		// 6. C++ #include
		{Path: "cpp/core/math.h", Lang: "cpp"},
		{Path: "cpp/app/calc.cpp", Lang: "cpp", Imports: []astcore.ImportSpec{{Target: "core/math.h"}}},
		// 7. Cross-language isolation: Java stdlib `java.util.List` MUST NOT link to Go `internal/util/list.go`!
		{Path: "internal/util/list.go", Lang: astcore.LangGo},
		{Path: "src/main/java/com/acme/api/ListUser.java", Lang: "java", Imports: []astcore.ImportSpec{{Target: "java.util.List"}}},
	}

	g := Build(dir, files)

	assertEdge := func(from, to string) {
		t.Helper()
		fid, ok1 := g.FileNodeID(from)
		tid, ok2 := g.FileNodeID(to)
		if !ok1 || !ok2 {
			t.Fatalf("missing node IDs for %s -> %s", from, to)
		}
		for _, e := range g.OutEdges(fid, model.EdgeImports) {
			if e.To == tid {
				return
			}
		}
		t.Errorf("expected EdgeImports %s -> %s, got edges: %+v", from, to, g.OutEdges(fid, model.EdgeImports))
	}

	assertEdge("src/main/java/com/acme/api/OrderController.java", "src/main/java/com/acme/pay/BillingService.java")
	assertEdge("crates/core-auth/src/verify.rs", "crates/core-auth/src/token.rs")
	assertEdge("crates/api/src/main.rs", "crates/core-auth/src/token.rs")
	assertEdge("web/src/pages/home.tsx", "web/src/lib/api.ts")
	assertEdge("svc/cmd/main.go", "svc/pkg/db/db.go")
	assertEdge("src/billing/api.py", "src/billing/calc.py")
	assertEdge("cpp/app/calc.cpp", "cpp/core/math.h")

	// Cross-language check: Java ListUser.java must have 0 edges into Go internal/util/list.go!
	if fid, ok := g.FileNodeID("src/main/java/com/acme/api/ListUser.java"); ok {
		if edges := g.OutEdges(fid, model.EdgeImports); len(edges) != 0 {
			t.Errorf("cross-language false edge from Java java.util.List: %+v", edges)
		}
	}
}

func TestWave10MonorepoWorkspacesRustMembersPythonRelativeAndJavaDomain(t *testing.T) {
	dir := t.TempDir()
	// 1. TS/JS monorepo: pnpm-workspace.yaml + packages/auth/package.json + tsconfig extends + mid-path wildcard
	_ = os.WriteFile(filepath.Join(dir, "pnpm-workspace.yaml"), []byte("packages:\n  - 'packages/*'\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "packages", "auth", "src"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "packages", "auth", "package.json"), []byte(`{"name":"@acme/auth","module":"src/index.ts"}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tsconfig.base.json"), []byte(`{"compilerOptions":{"paths":{"@app/*/utils":["apps/*/src/utils"]}}}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(`{"extends":"./tsconfig.base.json"}`), 0o644)

	// 2. Rust custom workspace members glob (`core/*`) + custom `[lib].path`
	_ = os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[workspace]\nmembers = [\"core/*\"]\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "core", "engine", "lib"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "core", "engine", "Cargo.toml"), []byte("[package]\nname = \"my-engine\"\n[lib]\npath = \"lib/mod.rs\"\n"), 0o644)

	files := []*astcore.FileFacts{
		{Path: "packages/auth/src/index.ts", Lang: astcore.LangTypeScript},
		{Path: "apps/web/src/utils.ts", Lang: astcore.LangTypeScript},
		{Path: "apps/web/src/page.ts", Lang: astcore.LangTypeScript, Imports: []astcore.ImportSpec{
			{Target: "@acme/auth"},
			{Target: "@app/web/utils"},
		}},
		{Path: "core/engine/lib/calc.rs", Lang: astcore.LangRust},
		{Path: "core/cli/src/main.rs", Lang: astcore.LangRust, Imports: []astcore.ImportSpec{{Target: "my_engine::calc"}}},
		// Python: `from .. import bar` and multi-line parens and `from pkg.sub import mod_b` must NOT explode into sibling files!
		{Path: "pkg/bar.py", Lang: astcore.LangPython},
		{Path: "pkg/unrelated.py", Lang: astcore.LangPython},
		{Path: "pkg/sub/mod_b.py", Lang: astcore.LangPython},
		{Path: "pkg/sub/other.py", Lang: astcore.LangPython},
		{Path: "pkg/sub/a.py", Lang: astcore.LangPython, Imports: []astcore.ImportSpec{
			{Target: ".. import (\n bar,\n)"},
			{Target: "pkg.sub import mod_b"},
		}},
	}
	g := Build(dir, files)
	hasEdge := func(from, to string) bool {
		fid, ok1 := g.FileNodeID(from)
		tid, ok2 := g.FileNodeID(to)
		if !ok1 || !ok2 {
			return false
		}
		for _, e := range g.OutEdges(fid, model.EdgeImports) {
			if e.To == tid {
				return true
			}
		}
		return false
	}

	if !hasEdge("apps/web/src/page.ts", "packages/auth/src/index.ts") {
		t.Errorf("failed to resolve pnpm workspace @acme/auth")
	}
	if !hasEdge("apps/web/src/page.ts", "apps/web/src/utils.ts") {
		t.Errorf("failed to resolve extended tsconfig mid-path wildcard @app/web/utils")
	}
	if !hasEdge("core/cli/src/main.rs", "core/engine/lib/calc.rs") {
		t.Errorf("failed to resolve Rust [workspace].members glob + custom [lib].path")
	}
	if !hasEdge("pkg/sub/a.py", "pkg/bar.py") || hasEdge("pkg/sub/a.py", "pkg/unrelated.py") {
		t.Errorf("Python `from .. import (bar,)` should link ONLY to pkg/bar.py (not pkg/unrelated.py)")
	}
	if !hasEdge("pkg/sub/a.py", "pkg/sub/mod_b.py") || hasEdge("pkg/sub/a.py", "pkg/sub/other.py") {
		t.Errorf("Python `from pkg.sub import mod_b` should link ONLY to mod_b.py (not other.py)")
	}

	// 3. Java/Kotlin Maven/Gradle InferDomain must resolve distinct domains, NOT collapse into "java/com"!
	if d := InferDomain("src/main/java/com/acme/billing/Service.java"); d != "billing" {
		t.Errorf("InferDomain(Java billing) = %q, want %q", d, "billing")
	}
	if d := InferDomain("src/main/kotlin/org/company/auth/Token.kt"); d != "auth" {
		t.Errorf("InferDomain(Kotlin auth) = %q, want %q", d, "auth")
	}
}

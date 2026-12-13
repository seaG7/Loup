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

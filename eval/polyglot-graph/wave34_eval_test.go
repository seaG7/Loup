package polyglotgraph_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// TestWave34_Core3AndSCIP_Eval validates Wave 34 Exit Gate (>= 95% accuracy) across:
//   - Go generics / pkg-qualified receivers / closures / dot-imports / foo_test
//   - TS React.memo / Radix JSX / TS 5.5 ${configDir} / Vue <template> / no Array<T> FP
//   - Python self / super / __init__.py / __all__ / FastAPI APIRouter
//   - Multi-unit SCIP + loup ctx + memory anchor body hashing across Rust, C#, Java, and C++
func TestWave34_Core3AndSCIP_Eval(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Manifests
	mustWrite("go.mod", "module example.com/eval34\n")
	mustWrite("pnpm-workspace.yaml", "packages: ['apps/*', 'packages/*']\n")
	mustWrite("packages/cfg/package.json", `{"name":"@eval/cfg","exports":{"./base":"./tsconfig.base.json"}}`)
	mustWrite("packages/cfg/tsconfig.base.json", `{"compilerOptions":{"paths":{"@/*":["${configDir}/src/*"]}}}`)
	mustWrite("apps/ui/tsconfig.json", `{"extends":"@eval/cfg/base"}`)

	p := astcore.NewParser()
	srcFiles := map[string]string{
		// Go
		"go/billing/svc.go":     "package billing\ntype Charger struct{}\nfunc (Charger) Charge(n int) error { return nil }\nfunc secret() {}\n",
		"go/api/handler.go":     "package api\nimport . \"example.com/eval34/go/billing\"\nfunc Handle[T any](c *Charger) error {\n\tfn := func() { var x *Charger; _ = x.Charge(2) }\n\tfn()\n\treturn c.Charge(1)\n}\n",
		"go/api/helper_test.go": "package api_test\nfunc mkFixture() int { return 1 }\n",
		"go/api/h_test.go":      "package api_test\nimport \"testing\"\nfunc TestH(t *testing.T) { _ = mkFixture() }\n",
		// TS + Vue
		"apps/ui/src/components/Btn.tsx":   "import * as React from 'react';\nconst Btn = React.memo(() => <button />);\nexport default /* memo */ Btn;\n",
		"apps/ui/src/components/Dialog.ts": "export const Content = () => null;\nexport class Order { push() {} }\n",
		"apps/ui/src/pages/Home.tsx":       "import Btn from '@/components/Btn';\nimport * as Dialog from '@/components/Dialog';\nexport function Home(orders: Array<Dialog.Order>) { orders.push(new Dialog.Order()); return <Dialog.Content><Btn /></Dialog.Content>; }\n",
		"apps/ui/src/pages/Dash.vue":       "<script setup lang=\"ts\">\nimport Btn from '@/components/Btn';\n</script>\n<template><Btn /></template>\n",
		// Python
		"py/pkg/__init__.py": "from .core import Engine\n__all__ = ['Engine']\n",
		"py/pkg/core.py":     "class Base:\n    def boot(self): pass\nclass Engine(Base):\n    def run(self):\n        self.step()\n        super().boot()\n    def step(self): pass\n",
		"py/pkg/other.py":    "def unused(): pass\n",
		"py/app/routes.py":   "import py.pkg\nimport fastapi\nrouter = fastapi.APIRouter(dependencies=[Depends(auth)], prefix='/api')\n@router.get('/ping')\ndef ping(): return 'ok'\n",
	}

	// Non-Core-3 files backed by multi-unit SCIP (Rust, C#, Java, C++)
	scipSources := map[string]string{
		"crates/core/src/lib.rs":      "pub struct Engine;\nimpl Engine {\n    pub fn verify(&self) -> bool {\n        true\n    }\n}\n",
		"dotnet/OrderService.cs":      "public class OrderService {\n    public bool SubmitAsync() {\n        return true;\n    }\n}\n",
		"java/BillingService.java":    "public class BillingService {\n    public void charge(String id) {\n    }\n}\n",
		"cpp/codec.cpp":               "namespace net {\nstruct Codec {\n    int encode(const char* buf) { return 1; }\n};\n}\n",
	}
	for rel, content := range scipSources {
		mustWrite(rel, content)
	}

	var parsed []*astcore.FileFacts
	for rel, content := range srcFiles {
		mustWrite(rel, content)
		ff, err := p.ParseFile(rel, []byte(content))
		if err != nil || ff == nil {
			t.Fatalf("ParseFile(%s) failed: %v", rel, err)
		}
		parsed = append(parsed, ff)
	}

	g := graph.Build(dir, parsed)

	// Overlay 4-language multi-unit SCIP (Rust, C#, Java, C++) with cross-unit edge!
	unitRust := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "crates/core/src/lib.rs",
		occs:    []evalSCIPOcc{{line: 2, sym: "rust-analyzer cargo core 0.1.0 Engine#verify().", isDef: true, encEndLine: 4}},
	}})
	unitCSharp := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "dotnet/OrderService.cs",
		occs: []evalSCIPOcc{
			{line: 1, sym: "scip-dotnet nuget App 1.0 App/OrderService#SubmitAsync(+1).", isDef: true, encEndLine: 3},
			{line: 2, sym: "rust-analyzer cargo core 0.1.0 Engine#verify().", isDef: false},
		},
	}})
	unitJava := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "java/BillingService.java",
		occs:    []evalSCIPOcc{{line: 1, sym: "scip-java maven com.acme 1.0 com/acme/BillingService#charge(java/lang/String).", isDef: true, encEndLine: 2}},
	}})
	unitCpp := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "cpp/codec.cpp",
		occs:    []evalSCIPOcc{{line: 2, sym: "scip-clang . . . net/Codec#encode(const char*).", isDef: true, encEndLine: 3}},
	}})
	g.OverlaySCIPMultiBytes([][]byte{unitRust, unitCSharp, unitJava, unitCpp})

	byPath := make(map[string]*astcore.FileFacts, len(parsed))
	for _, f := range parsed {
		byPath[f.Path] = f
	}
	allFiles := append(slices.Clone(parsed), g.SynthesizedFileFacts(byPath)...)

	// Run `loup ctx` (docs.ContextSliceWithOptions) on Rust, C#, Java, and C++ SCIP files!
	ctxRust := docs.ContextSliceWithOptions(dir, g, allFiles, nil, "crates/core/src/lib.rs", docs.ContextOptions{BudgetTokens: 1500})
	ctxCS := docs.ContextSliceWithOptions(dir, g, allFiles, nil, "dotnet/OrderService.cs", docs.ContextOptions{BudgetTokens: 1500})
	ctxJava := docs.ContextSliceWithOptions(dir, g, allFiles, nil, "java/BillingService.java", docs.ContextOptions{BudgetTokens: 1500})
	ctxCpp := docs.ContextSliceWithOptions(dir, g, allFiles, nil, "cpp/codec.cpp", docs.ContextOptions{BudgetTokens: 1500})

	// Verify SCIP memory anchor body hashing works on Rust!
	rawLookup := func(fp string) []byte { return []byte(scipSources[fp]) }
	bodyHashes := docindex.ComputeAnchorBodyHashes([]string{"crates/core/src/lib.rs#Engine.verify"}, allFiles, rawLookup)

	hasCaller := func(targetFile, targetSym, wantCallerFile, wantCallerSym string) bool {
		for _, n := range g.FindSymbolNodes(targetFile, targetSym) {
			for _, e := range g.InEdges(n.ID, model.EdgeCalls) {
				if int(e.From) < len(g.Nodes) {
					caller := g.Nodes[e.From]
					if (wantCallerFile == "" || caller.File == wantCallerFile) &&
						(wantCallerSym == "" || caller.Name == wantCallerSym) {
						return true
					}
				}
			}
		}
		return false
	}

	checks := []struct {
		name string
		pass bool
	}{
		{"go_dot_import_dep", slices.Contains(g.DirectDependencies("go/api/handler.go"), "go/billing/svc.go")},
		{"go_generic_receiver_caller", hasCaller("go/billing/svc.go", "Charger.Charge", "go/api/handler.go", "Handle")},
		{"go_foo_test_edge", hasCaller("go/api/helper_test.go", "mkFixture", "go/api/h_test.go", "TestH")},
		{"ts_configDir_btn_dep", slices.Contains(g.DirectDependencies("apps/ui/src/pages/Home.tsx"), "apps/ui/src/components/Btn.tsx")},
		{"ts_configDir_dialog_dep", slices.Contains(g.DirectDependencies("apps/ui/src/pages/Home.tsx"), "apps/ui/src/components/Dialog.ts")},
		{"ts_no_array_push_fp", !hasCaller("apps/ui/src/components/Dialog.ts", "Order.push", "apps/ui/src/pages/Home.tsx", "Home")},
		{"vue_configDir_btn_dep", slices.Contains(g.DirectDependencies("apps/ui/src/pages/Dash.vue"), "apps/ui/src/components/Btn.tsx")},
		{"py_init_no_fanout", slices.Contains(g.DirectDependencies("py/app/routes.py"), "py/pkg/__init__.py") && !slices.Contains(g.DirectDependencies("py/app/routes.py"), "py/pkg/other.py")},
		{"py_self_method_caller", hasCaller("py/pkg/core.py", "Engine.step", "py/pkg/core.py", "Engine.run")},
		{"py_super_method_caller", hasCaller("py/pkg/core.py", "Base.boot", "py/pkg/core.py", "Engine.run")},
		{"py_fastapi_balanced_prefix", func() bool {
			for _, f := range parsed {
				if f.Path == "py/app/routes.py" {
					return len(f.Routes) == 1 && f.Routes[0].Path == "/api/ping" && f.Routes[0].Handler == "ping"
				}
			}
			return false
		}()},
		{"scip_multi_unit_4langs_stats", g.SCIPStats.LoadedUnits == 4 && g.SCIPStats.TotalDocs == 4},
		{"scip_cross_unit_cs_to_rust", slices.Contains(g.DirectDependencies("dotnet/OrderService.cs"), "crates/core/src/lib.rs")},
		{"scip_ctx_rust", strings.Contains(ctxRust, "Engine.verify") && strings.Contains(ctxRust, "dotnet/OrderService.cs")},
		{"scip_ctx_csharp", strings.Contains(ctxCS, "OrderService.SubmitAsync")},
		{"scip_ctx_java", strings.Contains(ctxJava, "BillingService.charge")},
		{"scip_ctx_cpp", strings.Contains(ctxCpp, "Codec.encode")},
		{"scip_memory_anchor_body_hash", bodyHashes["crates/core/src/lib.rs#Engine.verify"] != ""},
	}

	passed := 0
	for _, c := range checks {
		if c.pass {
			passed++
		} else {
			t.Errorf("Wave 34 eval check FAILED: %s", c.name)
		}
	}
	acc := float64(passed) * 100.0 / float64(len(checks))
	if acc < 95.0 {
		t.Fatalf("Wave 34 eval accuracy %.1f%% < 95.0%% (%d/%d)", acc, passed, len(checks))
	}
}

type evalSCIPOcc struct {
	line       int
	sym        string
	isDef      bool
	encEndLine int
}

type evalSCIPDoc struct {
	relPath string
	occs    []evalSCIPOcc
}

func evalSCIPIndex(docs []evalSCIPDoc) []byte {
	var idx []byte
	for _, d := range docs {
		var docBuf []byte
		docBuf = evalProtoBytes(docBuf, 1, []byte(d.relPath))
		for _, o := range d.occs {
			var occBuf []byte
			var rng []byte
			rng = evalVarint(rng, uint64(o.line))
			rng = evalVarint(rng, 0)
			rng = evalVarint(rng, 5)
			occBuf = evalProtoBytes(occBuf, 1, rng)
			occBuf = evalProtoBytes(occBuf, 2, []byte(o.sym))
			if o.isDef {
				occBuf = evalProtoVarint(occBuf, 3, 1)
			}
			if o.encEndLine > o.line {
				occBuf = evalProtoVarint(occBuf, 7, uint64(o.line))
				occBuf = evalProtoVarint(occBuf, 7, 0)
				occBuf = evalProtoVarint(occBuf, 7, uint64(o.encEndLine))
				occBuf = evalProtoVarint(occBuf, 7, 1)
			}
			docBuf = evalProtoBytes(docBuf, 2, occBuf)
		}
		idx = evalProtoBytes(idx, 2, docBuf)
	}
	return idx
}

func evalVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func evalProtoVarint(b []byte, field, v uint64) []byte {
	b = evalVarint(b, (field<<3)|0)
	return evalVarint(b, v)
}

func evalProtoBytes(b []byte, field uint64, data []byte) []byte {
	b = evalVarint(b, (field<<3)|2)
	b = evalVarint(b, uint64(len(data)))
	return append(b, data...)
}

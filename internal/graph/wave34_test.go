package graph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave34_ExportedMethodParentSym_TSAndPython(t *testing.T) {
	p := astcore.NewParser()
	tsSvc, _ := p.ParseFile("src/billing.ts", []byte(`
export class BillingService {
  charge(amount: number): boolean {
    return this.audit(amount);
  }
  audit(amount: number): boolean {
    return amount > 0;
  }
}
`))
	tsCaller, _ := p.ParseFile("src/checkout.ts", []byte(`
import { BillingService } from './billing';
export function checkout() {
  const svc = new BillingService();
  return svc.charge(42);
}
`))
	pySvc, _ := p.ParseFile("pyapp/billing.py", []byte(`
class BillingService:
    def charge(self, amount: int) -> bool:
        return self.audit(amount)
    def audit(self, amount: int) -> bool:
        return amount > 0
`))
	pyCaller, _ := p.ParseFile("pyapp/checkout.py", []byte(`
from pyapp.billing import BillingService
def checkout():
    svc = BillingService()
    return svc.charge(42)
`))

	g := Build("", []*astcore.FileFacts{tsSvc, tsCaller, pySvc, pyCaller})

	// Check both TS and Python exported methods carry `BillingService.charge` -> `BillingService.audit`!
	for _, tc := range []struct {
		file   string
		caller string
		callee string
	}{
		{"src/billing.ts", "BillingService.charge", "BillingService.audit"},
		{"pyapp/billing.py", "BillingService.charge", "BillingService.audit"},
	} {
		fromID, ok1 := g.byCanonical["sym:"+tc.file+"#"+tc.caller]
		toID, ok2 := g.byCanonical["sym:"+tc.file+"#"+tc.callee]
		if !ok1 || !ok2 {
			t.Fatalf("%s: missing canonical method node(s): caller=%v callee=%v", tc.file, ok1, ok2)
		}
		foundEdge := false
		for _, e := range g.OutEdges(fromID, model.EdgeCalls) {
			if e.To == toID {
				foundEdge = true
				break
			}
		}
		if !foundEdge {
			t.Errorf("%s: missing intra-class EdgeCalls %s -> %s", tc.file, tc.caller, tc.callee)
		}
	}
}

func TestWave34_GoEmbeddedPromotion_DotImport_FooTest_ReplaceIsolation(t *testing.T) {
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
	mustWrite("svcA/go.mod", "module example.com/svcA\nreplace example.com/shared => ../sharedA\n")
	mustWrite("svcB/go.mod", "module example.com/svcB\nreplace example.com/shared => ../sharedB\n")
	mustWrite("sharedA/go.mod", "module example.com/shared\n")
	mustWrite("sharedB/go.mod", "module example.com/shared\n")

	p := astcore.NewParser()
	parse := func(rel, code string) *astcore.FileFacts {
		ff, err := p.ParseFile(rel, []byte(code))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return ff
	}

	files := []*astcore.FileFacts{
		parse("sharedA/lib.go", "package shared\nfunc Tag() string { return \"A\" }\n"),
		parse("sharedB/lib.go", "package shared\nfunc Tag() string { return \"B\" }\n"),
		parse("svcA/main.go", "package main\nimport . \"example.com/shared\"\ntype Base struct{}\nfunc (Base) Ping() {}\ntype Sub struct{ Base }\nfunc Run() { var s Sub; s.Ping(); _ = Tag() }\n"),
		parse("svcB/main.go", "package main\nimport \"example.com/shared\"\nfunc Run() { _ = shared.Tag() }\n"),
		parse("svcA/helper_test.go", "package main_test\nfunc sharedHelper() {}\n"),
		parse("svcA/a_test.go", "package main_test\nimport \"testing\"\nfunc TestOne(t *testing.T) { sharedHelper() }\n"),
	}
	g := Build(dir, files)

	// Per-go.mod replace isolation: svcA -> sharedA, svcB -> sharedB
	if !slices.Contains(g.DirectDependencies("svcA/main.go"), "sharedA/lib.go") || slices.Contains(g.DirectDependencies("svcA/main.go"), "sharedB/lib.go") {
		t.Errorf("svcA replace isolation broken: deps=%v mods=%+v", g.DirectDependencies("svcA/main.go"), g.resolver.goModules)
	}
	if !slices.Contains(g.DirectDependencies("svcB/main.go"), "sharedB/lib.go") || slices.Contains(g.DirectDependencies("svcB/main.go"), "sharedA/lib.go") {
		t.Errorf("svcB replace isolation broken: deps=%v mods=%+v", g.DirectDependencies("svcB/main.go"), g.resolver.goModules)
	}

	// Dot-import `Tag()` + embedded `Sub.Ping()` -> `Base.Ping`
	runID := g.byCanonical["sym:svcA/main.go#Run"]
	tagID := g.byCanonical["sym:sharedA/lib.go#Tag"]
	pingID := g.byCanonical["sym:svcA/main.go#Base.Ping"]
	var hasTag, hasPing bool
	for _, e := range g.OutEdges(runID, model.EdgeCalls) {
		if e.To == tagID {
			hasTag = true
		}
		if e.To == pingID {
			hasPing = true
		}
	}
	if !hasTag || !hasPing {
		t.Errorf("Go dot-import/embedded method promotion failed: dotTag=%v embeddedPing=%v", hasTag, hasPing)
	}

	// External test package `package main_test` sibling helper resolves
	testOneID := g.byCanonical["sym:svcA/a_test.go#TestOne"]
	helperNodes := g.FindSymbolNodes("svcA/helper_test.go", "sharedHelper")
	if len(helperNodes) != 1 {
		t.Fatalf("expected 1 node for sharedHelper, got %+v", helperNodes)
	}
	helperID := helperNodes[0].ID
	foundTestHelper := false
	for _, e := range g.OutEdges(testOneID, model.EdgeCalls) {
		if e.To == helperID {
			foundTestHelper = true
		}
	}
	if !foundTestHelper {
		t.Errorf("external package main_test sibling helper edge missing")
	}
}

func TestWave34_TSManifests_BarrelDefault_DotImport(t *testing.T) {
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
	// Inline pnpm-workspace.yaml + TS 5.5 ${configDir} + package.json exports in extends!
	mustWrite("pnpm-workspace.yaml", "packages: ['apps/*', 'packages/*']\n")
	mustWrite("packages/tsconfig/package.json", `{"name":"@acme/tsconfig","exports":{"./base":"./configs/base.json"}}`)
	mustWrite("packages/tsconfig/configs/base.json", `{"compilerOptions":{"paths":{"@/*":["${configDir}/src/*"]}}}`)
	mustWrite("apps/web/tsconfig.json", `{"extends":"@acme/tsconfig/base"}`)

	p := astcore.NewParser()
	parse := func(rel, code string) *astcore.FileFacts {
		ff, _ := p.ParseFile(rel, []byte(code))
		return ff
	}
	files := []*astcore.FileFacts{
		parse("apps/web/src/util/index.ts", "export function helper() { return 1; }\nexport default function defFn() { return 2; }\n"),
		parse("apps/web/src/util/barrel.ts", "export * from './index';\n"),
		parse("apps/web/src/util/sibling.ts", "import { helper } from '.';\nexport function useDot() { return helper(); }\n"),
		parse("apps/web/src/app.ts", "import defWrong from '@/util/barrel';\nimport { helper } from '@/util/barrel';\nexport function main() { helper(); defWrong(); }\n"),
	}
	g := Build(dir, files)

	// `.` relative import resolves to `apps/web/src/util/index.ts`
	if !slices.Contains(g.DirectDependencies("apps/web/src/util/sibling.ts"), "apps/web/src/util/index.ts") {
		t.Errorf("relative '.' import failed: deps=%v", g.DirectDependencies("apps/web/src/util/sibling.ts"))
	}
	// `${configDir}` + `@acme/tsconfig/base` via `exports` resolves `@/util/barrel`
	if !slices.Contains(g.DirectDependencies("apps/web/src/app.ts"), "apps/web/src/util/barrel.ts") {
		t.Errorf("TS 5.5 ${configDir} + exports extends failed: deps=%v", g.DirectDependencies("apps/web/src/app.ts"))
	}
	// `export *` re-exports `helper` but MUST NOT re-export `default` (`defFn`)!
	mainID := g.byCanonical["sym:apps/web/src/app.ts#main"]
	helperID := g.byCanonical["sym:apps/web/src/util/index.ts#helper"]
	defID := g.byCanonical["sym:apps/web/src/util/index.ts#defFn"]
	var callsHelper, callsDef bool
	for _, e := range g.OutEdges(mainID, model.EdgeCalls) {
		if e.To == helperID {
			callsHelper = true
		}
		if e.To == defID {
			callsDef = true
		}
	}
	if !callsHelper || callsDef {
		t.Errorf("ESM export * default rule failed: callsHelper=%v (want true) callsDef=%v (want false)", callsHelper, callsDef)
	}
}

func TestWave34_PythonInitNoFanout_AndConftestEdges(t *testing.T) {
	p := astcore.NewParser()
	parse := func(rel, code string) *astcore.FileFacts {
		ff, _ := p.ParseFile(rel, []byte(code))
		return ff
	}
	files := []*astcore.FileFacts{
		parse("pkg/__init__.py", "from .a import foo\n"),
		parse("pkg/a.py", "def foo(): return 1\n"),
		parse("pkg/unrelated.py", "def bar(): return 2\n"),
		parse("app/main.py", "import pkg\n"),
		parse("tests/conftest.py", "def client():\n    return object()\n"),
		parse("tests/test_api.py", "def test_health(client):\n    assert client is not None\n"),
	}
	g := Build("", files)

	// `import pkg` links ONLY `pkg/__init__.py`, NOT `pkg/unrelated.py`!
	deps := g.DirectDependencies("app/main.py")
	if !slices.Contains(deps, "pkg/__init__.py") || slices.Contains(deps, "pkg/unrelated.py") {
		t.Errorf("Python import pkg should resolve to pkg/__init__.py without fan-out, got %v", deps)
	}

	// `test_api.py -> conftest.py` edge + FindPairedTestsTiered includes `test_api.py` when `conftest.py` with `client` fixture changes!
	if !slices.Contains(g.DirectDependencies("tests/test_api.py"), "tests/conftest.py") {
		t.Errorf("expected test_api.py -> conftest.py edge, got %v", g.DirectDependencies("tests/test_api.py"))
	}
	paired := FindPairedTestsTiered(g, files, nil, []string{"tests/conftest.py"}, nil)
	if !slices.Contains(paired, "tests/test_api.py") {
		t.Errorf("expected FindPairedTestsTiered to select tests/test_api.py for modified conftest.py defining `client`, got %v", paired)
	}
}

func TestWave34_MultiUnitSCIP_ShortName_AndSynthesizedParity(t *testing.T) {
	// 1. scipShortSymbolName 5-field parsing, C++ spaces, backticks, (+N) overloads, single-param & multi-paren!
	cases := []struct {
		sym  string
		want string
	}{
		{"rust-analyzer cargo mycrate 0.1.0 billing/Engine#charge().", "Engine.charge"},
		{"scip-clang . . . std/`operator<<`(+1).", "operator<<"},
		{"scip-dotnet nuget App 1.0 App/OrderService#SubmitAsync(+2).", "OrderService.SubmitAsync"},
		{"scip-cpp . pkg 1.0 ns/Foo#bar(int, const char*).", "Foo.bar"},
		{"scip-java maven com.acme 1.0 com/acme/Foo#bar(java/lang/String).", "Foo.bar"},
		{"scip-java maven com.acme 1.0 com/acme/Outer(+1).Inner().", "Outer.Inner"},
	}
	for _, tc := range cases {
		if got := scipShortSymbolName(tc.sym); got != tc.want {
			t.Errorf("scipShortSymbolName(%q) = %q, want %q", tc.sym, got, tc.want)
		}
	}
	// Verify scipSHAMatches case-insensitive exact/prefix parity
	if !scipSHAMatches("ABCDEF1", "abcdef1234567890") || scipSHAMatches("abc", "abcdef1234567890") {
		t.Errorf("scipSHAMatches parity broken")
	}

	// 2. Multi-unit SCIP overlay with cross-unit call + SynthesizedFileFacts + FindSymbolNodes!
	unit1 := buildW34SCIPIndex([]w34SCIPDoc{
		{
			relPath: "crates/core/src/lib.rs",
			occs: []w34SCIPOcc{
				{line: 4, sym: "rust-analyzer cargo core 0.1.0 Engine#verify().", isDef: true, encEndLine: 12},
			},
		},
	})
	unit2 := buildW34SCIPIndex([]w34SCIPDoc{
		{
			relPath: "crates/api/src/handler.rs",
			occs: []w34SCIPOcc{
				{line: 2, sym: "rust-analyzer cargo api 0.1.0 handle().", isDef: true, encEndLine: 10},
				{line: 6, sym: "rust-analyzer cargo core 0.1.0 Engine#verify().", isDef: false},
			},
		},
	})

	g := Build("", nil)
	n := g.OverlaySCIPMultiBytes([][]byte{unit1, unit2})
	if n == 0 {
		t.Fatal("OverlaySCIPMultiBytes returned 0 edges")
	}
	if g.SCIPStats.LoadedUnits != 2 || g.SCIPStats.TotalDocs != 2 {
		t.Errorf("unexpected SCIPStats: %+v", g.SCIPStats)
	}
	if !slices.Contains(g.DirectDependencies("crates/api/src/handler.rs"), "crates/core/src/lib.rs") {
		t.Errorf("cross-unit SCIP edge missing: deps=%v", g.DirectDependencies("crates/api/src/handler.rs"))
	}
	synth := g.SynthesizedFileFacts(nil)
	if len(synth) != 2 {
		t.Fatalf("expected 2 synthesized SCIP FileFacts, got %d", len(synth))
	}
	foundVerify := g.FindSymbolNodes("crates/core/src/lib.rs", "verify")
	if len(foundVerify) != 1 || foundVerify[0].Name != "Engine.verify" {
		t.Errorf("FindSymbolNodes failed for SCIP Rust symbol: %+v", foundVerify)
	}
}

type w34SCIPOcc struct {
	line       int
	sym        string
	isDef      bool
	encEndLine int
}

type w34SCIPDoc struct {
	relPath string
	occs    []w34SCIPOcc
}

func buildW34SCIPIndex(docs []w34SCIPDoc) []byte {
	var idx []byte
	for _, d := range docs {
		var docBuf []byte
		docBuf = w34ProtoString(docBuf, 1, d.relPath)
		for _, o := range d.occs {
			var occBuf []byte
			var rng []byte
			rng = w34Varint(rng, uint64(o.line))
			rng = w34Varint(rng, 0)
			rng = w34Varint(rng, 5)
			occBuf = w34ProtoBytes(occBuf, 1, rng)
			occBuf = w34ProtoString(occBuf, 2, o.sym)
			if o.isDef {
				occBuf = w34ProtoVarint(occBuf, 3, 1) // Definition bit
			}
			if o.encEndLine > o.line {
				// Use unpacked wireType 0 for field 7 (enclosing_range) to test unpacked decoding!
				occBuf = w34ProtoVarint(occBuf, 7, uint64(o.line))
				occBuf = w34ProtoVarint(occBuf, 7, 0)
				occBuf = w34ProtoVarint(occBuf, 7, uint64(o.encEndLine))
				occBuf = w34ProtoVarint(occBuf, 7, 1)
			}
			docBuf = w34ProtoBytes(docBuf, 2, occBuf)
		}
		idx = w34ProtoBytes(idx, 2, docBuf)
	}
	return idx
}

func w34Varint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func w34ProtoVarint(b []byte, field uint64, v uint64) []byte {
	b = w34Varint(b, (field<<3)|0)
	return w34Varint(b, v)
}

func w34ProtoBytes(b []byte, field uint64, data []byte) []byte {
	b = w34Varint(b, (field<<3)|2)
	b = w34Varint(b, uint64(len(data)))
	return append(b, data...)
}

func w34ProtoString(b []byte, field uint64, s string) []byte {
	return w34ProtoBytes(b, field, []byte(s))
}

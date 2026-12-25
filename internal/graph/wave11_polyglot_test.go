package graph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave11B_PythonSubpkgInitAndConftestTransitivity(t *testing.T) {
	dir := t.TempDir()
	p := astcore.NewParser()
	writeParse := func(rel, body string) *astcore.FileFacts {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		ff, err := p.ParseFile(rel, []byte(body))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return ff
	}

	fInit := writeParse("app/billing/__init__.py", "def charge():\n    return 1\n")
	fCaller := writeParse("app/main.py", "from app import billing\ndef run():\n    return billing.charge()\n")
	fConf := writeParse("tests/conftest.py", "from app import billing\ndef billing_client():\n    return billing.charge()\n")
	fTestUses := writeParse("tests/unit/test_orders.py", "def test_checkout(billing_client):\n    assert billing_client == 1\n")
	fTestUnrel := writeParse("tests/unit/test_math.py", "def test_add():\n    assert 1 + 1 == 2\n")

	files := []*astcore.FileFacts{fInit, fCaller, fConf, fTestUses, fTestUnrel}
	g := Build(dir, files)

	// 1. `from app import billing` resolves directly to `app/billing/__init__.py`
	if deps := g.DirectDependencies("app/main.py"); !slices.Contains(deps, "app/billing/__init__.py") {
		t.Fatalf("expected app/main.py -> app/billing/__init__.py, got %v", deps)
	}

	// 2. FindPairedTests propagates through conftest.py fixture `billing_client` ONLY to test_orders.py
	paired := FindPairedTests(g, files, nil, []string{"app/billing/__init__.py"})
	if !slices.Contains(paired, "tests/unit/test_orders.py") {
		t.Fatalf("expected conftest fixture transitivity to include tests/unit/test_orders.py, got %v", paired)
	}
	if slices.Contains(paired, "tests/unit/test_math.py") {
		t.Fatalf("unrelated test_math.py must not be dragged in via conftest.py, got %v", paired)
	}
}

func TestWave11B_TSPackageImportsJSConfigAnd2StmtBarrel(t *testing.T) {
	dir := t.TempDir()
	p := astcore.NewParser()
	writeRaw := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeParse := func(rel, body string) *astcore.FileFacts {
		writeRaw(rel, body)
		ff, err := p.ParseFile(rel, []byte(body))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return ff
	}

	writeRaw("package.json", `{"name":"web","imports":{"#internal/*":"./src/internal/*.js","#cfg":"./src/cfg.ts"}}`)
	writeRaw("tsconfig.json", `{"compilerOptions":{"baseUrl":"src"}}`)
	writeRaw("jsconfig.json", `{"compilerOptions":{"baseUrl":".","paths":{"@ui/*":["src/ui/*"]}}}`)

	fCfg := writeParse("src/cfg.ts", "export function loadCfg() { return 1; }\n")
	fUtil := writeParse("src/internal/util.ts", "export function helper() { return 2; }\n")
	fBtn := writeParse("src/ui/button.ts", "export function RawButton() { return 3; }\n")
	fBarrel := writeParse("src/ui/index.ts", "import { RawButton } from './button';\nexport const Button = RawButton;\n")
	fApp := writeParse("src/app.ts", "import { loadCfg } from '#cfg';\nimport { helper } from '#internal/util';\nimport { Button } from '@ui/index';\nexport function boot() { loadCfg(); helper(); Button(); }\n")

	files := []*astcore.FileFacts{fCfg, fUtil, fBtn, fBarrel, fApp}
	g := Build(dir, files)

	deps := g.DirectDependencies("src/app.ts")
	for _, want := range []string{"src/cfg.ts", "src/internal/util.ts", "src/ui/index.ts"} {
		if !slices.Contains(deps, want) {
			t.Fatalf("expected src/app.ts to resolve %s, got %v", want, deps)
		}
	}
	callers := g.CallersOfSymbol("src/ui/button.ts", "RawButton")
	foundApp := false
	for _, c := range callers {
		if c.CallerFile == "src/app.ts" {
			foundApp = true
		}
	}
	if !foundApp {
		t.Fatalf("expected 2-stmt barrel alias `export const Button = RawButton` to link src/app.ts -> RawButton, got %+v", callers)
	}
}

func TestWave11B_GoGenericsTypeArgsAndEmbeddedInterface(t *testing.T) {
	dir := t.TempDir()
	p := astcore.NewParser()
	writeRaw := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeParse := func(rel, body string) *astcore.FileFacts {
		writeRaw(rel, body)
		ff, err := p.ParseFile(rel, []byte(body))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return ff
	}

	writeRaw("go.mod", "module example.com/app\n\ngo 1.24\n")
	fModel := writeParse("internal/model/item.go", "package model\ntype Entity interface { EntityID() string }\ntype Order struct { ID string }\nfunc (Order) EntityID() string { return \"1\" }\n")
	fStore := writeParse("internal/store/store.go", "package store\nimport \"example.com/app/internal/model\"\ntype Reader interface { FetchRecord(id string) string }\ntype ReadWriter interface { Reader; SaveRecord(id string) error }\ntype Repo[T model.Entity] struct{}\nfunc Decode[T any](raw string) T { var z T; return z }\nfunc Run(rw ReadWriter) { _ = rw.FetchRecord(\"1\"); _ = Decode[model.Order](\"x\") }\n")
	fImpl := writeParse("internal/store/mem.go", "package store\ntype MemStore struct{}\nfunc (MemStore) FetchRecord(id string) string { return id }\nfunc (MemStore) SaveRecord(id string) error { return nil }\ntype PartialStore struct{}\nfunc (PartialStore) SaveRecord(id string) error { return nil }\n")

	files := []*astcore.FileFacts{fModel, fStore, fImpl}
	g := Build(dir, files)

	// 1. Generic type-param constraint `Repo[T model.Entity]` and generic call type-arg `Decode[model.Order]`
	hasOrderRef := false
	for _, c := range g.CallersOfSymbol("internal/model/item.go", "Order") {
		if c.CallerFile == "internal/store/store.go" {
			hasOrderRef = true
		}
	}
	if !hasOrderRef {
		t.Fatalf("expected Decode[model.Order] type-arg caller from store.go, got %+v", g.CallersOfSymbol("internal/model/item.go", "Order"))
	}
	hasEntityRef := false
	for _, c := range g.CallersOfSymbol("internal/model/item.go", "Entity") {
		if c.CallerFile == "internal/store/store.go" {
			hasEntityRef = true
		}
	}
	if !hasEntityRef {
		t.Fatalf("expected Repo[T model.Entity] constraint caller from store.go, got %+v", g.CallersOfSymbol("internal/model/item.go", "Entity"))
	}

	// 2. 1-hop embedded interface `ReadWriter` embeds `Reader`:
	//    MemStore implements BOTH FetchRecord+SaveRecord -> EdgeExtends MemStore -> ReadWriter;
	//    PartialStore implements ONLY SaveRecord -> must NOT get EdgeExtends to ReadWriter!
	rwID, okRW := g.byCanonical["sym:internal/store/store.go#ReadWriter"]
	memID, okMem := g.byCanonical["sym:internal/store/mem.go#MemStore"]
	partID, okPart := g.byCanonical["sym:internal/store/mem.go#PartialStore"]
	if !okRW || !okMem || !okPart {
		t.Fatalf("missing expected symbol nodes: rw=%v mem=%v part=%v", okRW, okMem, okPart)
	}
	memExtendsRW := false
	partExtendsRW := false
	for _, e := range g.Edges {
		if e.To == rwID && e.From == memID {
			memExtendsRW = true
		}
		if e.To == rwID && e.From == partID {
			partExtendsRW = true
		}
	}
	if !memExtendsRW {
		t.Fatalf("expected MemStore -> ReadWriter EdgeExtends via embedded Reader")
	}
	if partExtendsRW {
		t.Fatalf("PartialStore (missing embedded Reader.FetchRecord) must NOT extend ReadWriter")
	}
}

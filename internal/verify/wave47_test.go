package verify

import (
	"context"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave47_C1_BarrelCallersGoStructFieldsOpenAPISchemaAndRouterMount(t *testing.T) {
	p := astcore.NewParser()

	// 1. TS barrel re-export broken caller detection
	baseLogin, _ := p.ParseFile("src/auth/login.ts", []byte("export function verifyToken(t: string) { return t.length > 0; }\n"))
	headLogin, _ := p.ParseFile("src/auth/login.ts", []byte("export function verifyJWT(t: string) { return t.length > 0; }\n"))
	barrel, _ := p.ParseFile("src/auth/index.ts", []byte("export * from './login';\n"))
	callerTS, _ := p.ParseFile("src/app.ts", []byte("import { verifyToken } from './auth';\nexport function run() { return verifyToken('x'); }\n"))
	gTS := graph.Build("", []*astcore.FileFacts{headLogin, barrel, callerTS})
	fsTS := checkPartialRefactorCallers(context.Background(), nil, "", "", []FilePair{{Path: "src/auth/login.ts", Base: baseLogin, Head: headLogin}}, []*astcore.FileFacts{headLogin, barrel, callerTS}, gTS)
	if len(fsTS) == 0 || fsTS[0].RuleID != "PARTIAL_REFACTOR_BROKEN_CALLER" {
		t.Fatalf("expected PARTIAL_REFACTOR_BROKEN_CALLER through TS barrel, got %+v", fsTS)
	}

	// 2. Go removed struct field breaks keyed struct literal; additive field produces 0 findings
	baseCfg, _ := p.ParseFile("cfg/cfg.go", []byte("package cfg\ntype Options struct { Host string; LegacyPort int }\n"))
	headCfgRemoved, _ := p.ParseFile("cfg/cfg.go", []byte("package cfg\ntype Options struct { Host string }\n"))
	headCfgAdditive, _ := p.ParseFile("cfg/cfg.go", []byte("package cfg\ntype Options struct { Host string; LegacyPort int; Timeout int }\n"))
	callerGo, _ := p.ParseFile("cfg/use.go", []byte("package cfg\nfunc New() Options { return Options{Host: \"a\", LegacyPort: 80} }\n"))
	fsFld := checkDeletedGoStructFields("", []FilePair{{Path: "cfg/cfg.go", Base: baseCfg, Head: headCfgRemoved}}, []*astcore.FileFacts{headCfgRemoved, callerGo}, nil)
	if len(fsFld) == 0 || !strings.Contains(fsFld[0].Message, "Options.LegacyPort") {
		t.Fatalf("expected PARTIAL_REFACTOR_BROKEN_TYPE on Options.LegacyPort, got %+v", fsFld)
	}
	if fsAdd := checkDeletedGoStructFields("", []FilePair{{Path: "cfg/cfg.go", Base: baseCfg, Head: headCfgAdditive}}, []*astcore.FileFacts{headCfgAdditive, callerGo}, nil); len(fsAdd) != 0 {
		t.Fatalf("expected 0 findings on additive Go struct field, got %+v", fsAdd)
	}

	// 3. OpenAPI requestBody & components.schemas breaking changes
	baseOAS := []byte(`openapi: 3.0.3
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [item]
              properties:
                item: { type: string }
                status: { type: string, enum: [draft, paid] }
components:
  schemas:
    Order:
      type: object
      properties:
        id: { type: string }
        total: { type: integer }
`)
	headOAS := []byte(`openapi: 3.0.3
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [item, currency]
              properties:
                item: { type: integer }
                currency: { type: string }
                status: { type: string, enum: [paid] }
components:
  schemas:
    Order:
      type: object
      properties:
        id: { type: string }
`)
	oasFs := CheckOpenAPIBreakingChanges("openapi.yaml", baseOAS, headOAS)
	joined := ""
	for _, f := range oasFs {
		joined += f.Message + "\n"
	}
	for _, want := range []string{`new required requestBody field "currency"`, `changed type "string" -> "integer"`, `enum value "draft" removed`, `property "total" removed`} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected OpenAPI finding containing %q, got:\n%s", want, joined)
		}
	}

	// 4. FastAPI include_router prefix + 3-line multiline fetch()
	baseRouter, _ := p.ParseFile("backend/orders.py", []byte("@router.delete('/orders/{id}')\ndef del_order(id): pass\n"))
	headRouter, _ := p.ParseFile("backend/orders.py", []byte("# deleted\n"))
	mainPy := []byte("app.include_router(orders_router, prefix='/api/v1')\n")
	feTS := []byte("export async function removeOrder(id: string) {\n  return fetch(\n    `/api/v1/orders/${id}`,\n    { method: 'DELETE' }\n  );\n}\n")
	feFs := CheckFullStackRouteDrift(
		context.Background(),
		nil,
		"",
		StagePR,
		map[string]bool{"/orders/{id}": true},
		[]FilePair{{Path: "backend/orders.py", Base: baseRouter, Head: headRouter}},
		[]*astcore.FileFacts{headRouter},
		[]string{"backend/main.py", "frontend/api.ts"},
		map[string][]byte{
			"backend/main.py": mainPy,
			"frontend/api.ts": feTS,
		},
	)
	if len(feFs) == 0 || feFs[0].RuleID != "FRONTEND_BROKEN_API_ROUTE" {
		t.Fatalf("expected FRONTEND_BROKEN_API_ROUTE for FastAPI mounted prefix + 3-line fetch(), got %+v", feFs)
	}
}

func TestWave47_RedTeamRegressions(t *testing.T) {
	p := astcore.NewParser()

	// MF-3: Cross-package Go same-name struct literal must NOT false-positive
	baseCfg, _ := p.ParseFile("pkg/a/cfg.go", []byte("package a\ntype Options struct { Host string; LegacyPort int }\n"))
	headCfg, _ := p.ParseFile("pkg/a/cfg.go", []byte("package a\ntype Options struct { Host string }\n"))
	otherPkg, _ := p.ParseFile("pkg/b/other.go", []byte("package b\ntype Options struct { LegacyPort int }\nfunc Make() Options { return Options{LegacyPort: 90} }\n"))
	gGo := graph.Build("", []*astcore.FileFacts{headCfg, otherPkg})
	if fs := checkDeletedGoStructFields("", []FilePair{{Path: "pkg/a/cfg.go", Base: baseCfg, Head: headCfg}}, []*astcore.FileFacts{headCfg, otherPkg}, gGo); len(fs) != 0 {
		t.Fatalf("MF-3 cross-package same-name struct must not FP, got %+v", fs)
	}

	// MF-4: TS barrel that does NOT re-export the deleted symbol must NOT false-positive
	baseA, _ := p.ParseFile("src/mod/a.ts", []byte("export function helper() {}\nexport function keep() {}\n"))
	headA, _ := p.ParseFile("src/mod/a.ts", []byte("export function keep() {}\n"))
	baseB, _ := p.ParseFile("src/mod/b.ts", []byte("export function helper() {}\n"))
	barrel, _ := p.ParseFile("src/mod/index.ts", []byte("export { keep } from './a';\nexport { helper } from './b';\n"))
	caller, _ := p.ParseFile("src/app.ts", []byte("import { helper } from './mod';\nexport function run() { return helper(); }\n"))
	gTS := graph.Build("", []*astcore.FileFacts{headA, baseB, barrel, caller})
	if fs := checkPartialRefactorCallers(context.Background(), nil, "", "", []FilePair{{Path: "src/mod/a.ts", Base: baseA, Head: headA}}, []*astcore.FileFacts{headA, baseB, barrel, caller}, gTS); len(fs) != 0 {
		t.Fatalf("MF-4 unrelated barrel re-export must not FP, got %+v", fs)
	}

	// MF-5: Go multi-return forwarding foo(bar()) must NOT false-positive arity check
	baseFn, _ := p.ParseFile("pkg/m/fn.go", []byte("package m\nfunc Target(a int) {}\n"))
	headFn, _ := p.ParseFile("pkg/m/fn.go", []byte("package m\nfunc Target(a, b int) {}\n"))
	fwdCaller, _ := p.ParseFile("pkg/m/use.go", []byte("package m\nfunc pair() (int, int) { return 1, 2 }\nfunc Use() { Target(pair()) }\n"))
	if fs := checkPartialRefactorCallers(context.Background(), nil, "", "", []FilePair{{Path: "pkg/m/fn.go", Base: baseFn, Head: headFn}}, []*astcore.FileFacts{headFn, fwdCaller}, nil); len(fs) != 0 {
		t.Fatalf("MF-5 Go multi-return forwarding Target(pair()) must not FP, got %+v", fs)
	}

	// MF-6: OpenAPI 3.1 type array + allOf flattening + request-only schema (no duplicate response FP)
	baseOAS := []byte(`openapi: 3.1.0
paths:
  /items:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateItemReq'
components:
  schemas:
    BaseReq:
      type: object
      properties:
        name: { type: ["string", "null"] }
    CreateItemReq:
      allOf:
        - $ref: '#/components/schemas/BaseReq'
        - type: object
          properties:
            legacy: { type: string }
`)
	headOAS := []byte(`openapi: 3.1.0
paths:
  /items:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateItemReq'
components:
  schemas:
    BaseReq:
      type: object
      properties:
        name: { type: ["string", "null"] }
    CreateItemReq:
      allOf:
        - $ref: '#/components/schemas/BaseReq'
        - type: object
          required: [sku]
          properties:
            sku: { type: string }
`)
	oasFs := CheckOpenAPIBreakingChanges("openapi.yaml", baseOAS, headOAS)
	reqCount := 0
	for _, f := range oasFs {
		if strings.Contains(f.Message, `new required requestBody field "sku"`) {
			reqCount++
		}
		if strings.Contains(f.Message, `property "legacy" removed`) {
			t.Errorf("MF-6 request-only schema CreateItemReq must not emit response property-removed FP: %+v", f)
		}
		if strings.Contains(f.Message, `"name"`) {
			t.Errorf("MF-6 unchanged OpenAPI 3.1 type array must not emit FP: %+v", f)
		}
	}
	if reqCount != 1 {
		t.Fatalf("MF-6 expected exactly 1 new required requestBody field finding via allOf, got %d (%+v)", reqCount, oasFs)
	}

	// MF-7: Mounted surviving route + sibling fetch() method must NOT bleed across calls
	baseR, _ := p.ParseFile("backend/orders.py", []byte("@router.get('/orders/{id}')\ndef get_o(id): pass\n@router.delete('/orders/{id}')\ndef del_o(id): pass\n"))
	headR, _ := p.ParseFile("backend/orders.py", []byte("@router.get('/orders/{id}')\ndef get_o(id): pass\n"))
	mainPy := []byte("app.include_router(orders_router, prefix='/api/v1')\n")
	feTS := []byte("export async function load(id: string) {\n  const a = await fetch(`/api/v1/orders/${id}`);\n  const b = await fetch('/api/v1/other', { method: 'DELETE' });\n  return [a, b];\n}\n")
	feFs := CheckFullStackRouteDrift(
		context.Background(),
		nil,
		"",
		StagePR,
		map[string]bool{"/orders/{id}": true},
		[]FilePair{{Path: "backend/orders.py", Base: baseR, Head: headR}},
		[]*astcore.FileFacts{headR},
		[]string{"backend/main.py", "frontend/api.ts"},
		map[string][]byte{"backend/main.py": mainPy, "frontend/api.ts": feTS},
	)
	if len(feFs) != 0 {
		t.Fatalf("MF-7 surviving mounted GET + sibling DELETE fetch must not FP, got %+v", feFs)
	}
}

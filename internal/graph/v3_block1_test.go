package graph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block1SymbolEdgesGoPrecisionBarrelAndLeiden(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)

	p := astcore.NewParser()
	// Two files in `internal/core`: `risk.go` defines ScoreRisk, `glob.go` defines MatchGlob.
	// `sibling.go` in same Go package calls ScoreRisk WITHOUT an import!
	riskFF, _ := p.ParseFile("internal/core/risk.go", []byte("package core\n// ScoreRisk computes risk score.\nfunc ScoreRisk(x int) int { return x * 2 }\n"))
	globFF, _ := p.ParseFile("internal/core/glob.go", []byte("package core\nfunc MatchGlob(a, b string) bool { return a == b }\n"))
	sibFF, _ := p.ParseFile("internal/core/sibling.go", []byte("package core\nfunc ComputeBundle(n int) int { return ScoreRisk(n) }\n"))
	// `cmd/app/main.go` imports `internal/core` and ONLY calls `core.MatchGlob` (NOT ScoreRisk!)
	appFF, _ := p.ParseFile("cmd/app/main.go", []byte("package main\nimport \"example.com/demo/internal/core\"\nfunc Run() bool { return core.MatchGlob(\"a\", \"b\") }\n"))
	// `cmd/cli/check.go` imports `internal/core` and calls `core.ScoreRisk`!
	cliFF, _ := p.ParseFile("cmd/cli/check.go", []byte("package cli\nimport \"example.com/demo/internal/core\"\nfunc Eval() int { return core.ScoreRisk(5) }\n"))

	// TS barrel pass-through: `src/auth/verify.ts` -> re-exported via `src/auth/index.ts` -> called by `src/api/handler.ts`!
	tsVerify, _ := p.ParseFile("src/auth/verify.ts", []byte("export function verifySession(tok: string): boolean { return tok.length > 0 }\n"))
	tsBarrel, _ := p.ParseFile("src/auth/index.ts", []byte("export { verifySession } from './verify'\n"))
	tsHandler, _ := p.ParseFile("src/api/handler.ts", []byte("import { verifySession } from '../auth/index'\nexport function handleReq(t: string) { return verifySession(t) }\n"))

	// Two tests in `internal/core/`: `risk_test.go` calls ScoreRisk, `glob_test.go` calls MatchGlob
	riskTest, _ := p.ParseFile("internal/core/risk_test.go", []byte("package core\nimport \"testing\"\nfunc TestScoreRisk(t *testing.T) { if ScoreRisk(2) != 4 { t.Fail() } }\n"))
	globTest, _ := p.ParseFile("internal/core/glob_test.go", []byte("package core\nimport \"testing\"\nfunc TestMatchGlob(t *testing.T) { if !MatchGlob(\"a\", \"a\") { t.Fail() } }\n"))

	all := []*astcore.FileFacts{riskFF, globFF, sibFF, appFF, cliFF, tsVerify, tsBarrel, tsHandler, riskTest, globTest}
	g := Build(dir, all)

	// 1. Go exact symbol callers: ScoreRisk MUST list `cmd/cli/check.go` AND same-package `internal/core/sibling.go`,
	//    and MUST NOT list `cmd/app/main.go` (which only calls MatchGlob)!
	callers := g.CallersOfSymbol("internal/core/risk.go", "ScoreRisk")
	callerFiles := make([]string, 0, len(callers))
	for _, c := range callers {
		callerFiles = append(callerFiles, c.CallerFile)
	}
	if !slices.Contains(callerFiles, "cmd/cli/check.go") || !slices.Contains(callerFiles, "internal/core/sibling.go") {
		t.Fatalf("expected cmd/cli/check.go + same-package sibling.go callers, got: %+v", callers)
	}
	if slices.Contains(callerFiles, "cmd/app/main.go") {
		t.Fatalf("Go package fan-out leaked unrelated cmd/app/main.go into ScoreRisk callers: %+v", callers)
	}

	// 2. SymbolBlastRadius on risk.go MUST exclude unrelated cmd/app/main.go!
	br := g.SymbolBlastRadius([]string{"internal/core/risk.go"}, 1)
	if !slices.Contains(br, "cmd/cli/check.go") || !slices.Contains(br, "internal/core/sibling.go") || slices.Contains(br, "cmd/app/main.go") {
		t.Fatalf("unexpected SymbolBlastRadius for risk.go: %v", br)
	}

	// 3. TS barrel pass-through: verifySession callers MUST resolve through index.ts to src/api/handler.ts!
	tsCallers := g.CallersOfSymbol("src/auth/verify.ts", "verifySession")
	foundHandler := false
	for _, c := range tsCallers {
		if c.CallerFile == "src/api/handler.ts" && c.Confidence >= model.ConfAST {
			foundHandler = true
		}
	}
	if !foundHandler {
		t.Fatalf("expected barrel pass-through caller src/api/handler.ts, got: %+v", tsCallers)
	}

	// 4. TraceSymbolFlow along real EdgeCalls from cmd/cli/check.go#Eval -> internal/core/risk.go#ScoreRisk!
	flow := g.TraceSymbolFlow("cmd/cli/check.go", "Eval", 3)
	if len(flow) == 0 || flow[0].ToFile != "internal/core/risk.go" || flow[0].ToSym != "ScoreRisk" {
		t.Fatalf("expected EdgeCalls flow Eval -> ScoreRisk, got: %+v", flow)
	}

	// 5. Symbol-ranked paired tests: editing risk.go MUST rank risk_test.go #1 ahead of glob_test.go!
	paired := FindPairedTests(g, all, nil, []string{"internal/core/risk.go"})
	if len(paired) == 0 || paired[0] != "internal/core/risk_test.go" {
		t.Fatalf("expected risk_test.go ranked #1 for risk.go, got: %v", paired)
	}

	// 6. Pure-Go Leiden FunctionalClusters returns non-empty deterministic clusters!
	clusters := g.FunctionalClusters()
	if len(clusters) == 0 {
		t.Fatalf("expected non-empty FunctionalClusters")
	}
}

func TestV3Block1RedTeamGoReceiverMethodAndPythonRustBindings(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)

	p := astcore.NewParser()
	// Go receiver method (`Engine.Charge`) called via `eng.Charge()` from another package AND same package!
	engFF, _ := p.ParseFile("internal/billing/engine.go", []byte("package billing\ntype Engine struct{}\nfunc (e *Engine) Charge() error { return nil }\n"))
	callerFF, _ := p.ParseFile("cmd/api/pay.go", []byte("package api\nimport \"example.com/demo/internal/billing\"\nfunc Pay(e *billing.Engine) error { return e.Charge() }\n"))
	pyFF, _ := p.ParseFile("svc/worker.py", []byte("from pkg.auth import verify_tok as vt\ndef run(x):\n    return vt(x)\n"))
	rsFF, _ := p.ParseFile("src/lib.rs", []byte("pub use crate::core::{\n    Foo as Bar,\n    Baz,\n};\n"))

	// Verify Go 0-arg method didn't miscount receiver as ParamCount=1
	for _, s := range engFF.Symbols {
		if s.Name == "Engine.Charge" && s.ParamCount != 0 {
			t.Fatalf("expected 0-arg Go method ParamCount=0, got %d", s.ParamCount)
		}
	}
	// Verify Python bindings populated!
	if len(pyFF.Imports) == 0 || len(pyFF.Imports[0].Bindings) == 0 || pyFF.Imports[0].Bindings[0].LocalName != "vt" {
		t.Fatalf("expected Python import binding `vt`, got: %+v", pyFF.Imports)
	}
	// Verify Rust multi-line brace-group bindings populated cleanly!
	if len(rsFF.Imports) < 2 || len(rsFF.Imports[0].Bindings) == 0 || rsFF.Imports[0].Bindings[0].LocalName != "Bar" || !rsFF.Imports[0].Bindings[0].IsReExport {
		t.Fatalf("expected Rust multi-line pub use binding `Bar` (re-export), got: %+v", rsFF.Imports)
	}

	g := Build(dir, []*astcore.FileFacts{engFF, callerFF})
	callers := g.CallersOfSymbol("internal/billing/engine.go", "Engine.Charge")
	if len(callers) == 0 || callers[0].CallerFile != "cmd/api/pay.go" {
		t.Fatalf("expected Go receiver method caller cmd/api/pay.go, got: %+v", callers)
	}
	// Short leaf lookup must also resolve!
	if shortCallers := g.CallersOfSymbol("internal/billing/engine.go", "Charge"); len(shortCallers) == 0 {
		t.Fatalf("expected CallersOfSymbol leaf lookup `Charge` to resolve")
	}
}

package graph

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave47_C1_FileReExportsTargetBarrels(t *testing.T) {
	p := astcore.NewParser()
	fAuth, _ := p.ParseFile("src/auth/login.ts", []byte("export function login(u: string) { return u; }\n"))
	fBarrel, _ := p.ParseFile("src/auth/index.ts", []byte("export { login } from './login';\n"))
	fRootBarrel, _ := p.ParseFile("src/index.ts", []byte("export * from './auth';\n"))

	fPySub, _ := p.ParseFile("pkg/core/calc.py", []byte("def total(x): return x\n"))
	fPyInit, _ := p.ParseFile("pkg/core/__init__.py", []byte("from .calc import total\n"))

	g := Build("", []*astcore.FileFacts{fAuth, fBarrel, fRootBarrel, fPySub, fPyInit})

	if !g.FileReExportsTarget("src/auth/index.ts", "src/auth/login.ts") {
		t.Fatal("expected 1-hop TS barrel FileReExportsTarget = true")
	}
	if !g.FileReExportsTarget("src/index.ts", "src/auth/login.ts") {
		t.Fatal("expected 2-hop nested TS barrel FileReExportsTarget = true")
	}
	if !g.FileReExportsTarget("pkg/core/__init__.py", "pkg/core/calc.py") {
		t.Fatal("expected Python __init__.py FileReExportsTarget = true")
	}
	if g.FileReExportsTarget("src/auth/login.ts", "pkg/core/calc.py") {
		t.Fatal("expected unrelated non-barrel FileReExportsTarget = false")
	}
}

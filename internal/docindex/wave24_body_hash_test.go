package docindex

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave24_AnchorBodyHashSemanticDriftAndCommentImmunity(t *testing.T) {
	p := astcore.NewParser()

	// 1. Python: changing a constant threshold inside a function body (signature unchanged!) MUST drift,
	//    while editing comments/docstrings/whitespace MUST keep the exact same hash!
	pyOrig := `def compute_margin(price: float) -> float:
    """Original docstring."""
    # old comment
    ratio = 0.908
    return price * ratio
`
	pyReformatted := `def compute_margin(price: float) -> float:
    """Updated docstring explaining collateral."""
    # completely different comment
    ratio = 0.908

    return price * ratio
`
	pyChangedLogic := `def compute_margin(price: float) -> float:
    """Original docstring."""
    ratio = 0.933
    return price * ratio
`
	ffOrig, _ := p.ParseFile("src/margin.py", []byte(pyOrig))
	ffRef, _ := p.ParseFile("src/margin.py", []byte(pyReformatted))
	ffChg, _ := p.ParseFile("src/margin.py", []byte(pyChangedLogic))

	sigH, _ := ComputeAnchorHashes([]string{"src/margin.py#compute_margin"}, []*astcore.FileFacts{ffOrig})
	bodyH := ComputeAnchorBodyHashes([]string{"src/margin.py#compute_margin"}, []*astcore.FileFacts{ffOrig}, func(path string) []byte {
		return []byte(pyOrig)
	})
	if bodyH["src/margin.py#compute_margin"] == "" {
		t.Fatalf("expected non-empty body hash for Python function")
	}
	rec := model.MemoryRecord{
		ID:               "m-margin",
		Anchors:          []string{"src/margin.py#compute_margin"},
		AnchorHashes:     sigH,
		AnchorBodyHashes: bodyH,
	}

	// Comment/docstring/whitespace edit -> MUST NOT drift!
	if stale, reason := MemoryAnchorDriftStatusWithRaw(rec, map[string]*astcore.FileFacts{"src/margin.py": ffRef}, func(string) []byte {
		return []byte(pyReformatted)
	}); stale {
		t.Fatalf("expected comment/docstring/whitespace edit to stay fresh, got stale: %s\norig=%q\nref=%q",
			reason, canonicalizePythonAnchorBody("src/margin.py", pyOrig), canonicalizePythonAnchorBody("src/margin.py", pyReformatted))
	}

	// Numeric literal change (0.908 -> 0.933) with unchanged signature -> MUST detect implementation drift!
	stale, reason := MemoryAnchorDriftStatusWithRaw(rec, map[string]*astcore.FileFacts{"src/margin.py": ffChg}, func(string) []byte {
		return []byte(pyChangedLogic)
	})
	if !stale || !strings.Contains(reason, "implementation changed") {
		t.Fatalf("expected semantic body drift detection on 0.908->0.933, got stale=%v reason=%q", stale, reason)
	}

	// 2. Go: reformatting/comments stay identical, logic change drifts!
	goOrig := "package p\nfunc Limit() int {\n\t// comment\n\treturn 100\n}\n"
	goRef := "package p\nfunc Limit() int {\n\t// other comment\n\n\treturn 100\n}\n"
	goChg := "package p\nfunc Limit() int {\n\treturn 200\n}\n"
	if HashAnchorBody(astcore.LangGo, "p.go", goOrig) != HashAnchorBody(astcore.LangGo, "p.go", goRef) {
		t.Fatalf("expected Go comment/whitespace edit to keep identical body hash")
	}
	if HashAnchorBody(astcore.LangGo, "p.go", goOrig) == HashAnchorBody(astcore.LangGo, "p.go", goChg) {
		t.Fatalf("expected Go literal change 100->200 to change body hash")
	}

	// 3. Container class symbol MUST be skipped from body hashing (adding an unrelated method shouldn't false-stale).
	pyCls := "class Service:\n    def a(self):\n        return 1\n"
	ffCls, _ := p.ParseFile("src/svc.py", []byte(pyCls))
	clsBody := ComputeAnchorBodyHashes([]string{"src/svc.py#Service"}, []*astcore.FileFacts{ffCls}, func(string) []byte {
		return []byte(pyCls)
	})
	if len(clsBody) != 0 {
		t.Fatalf("expected container class anchor to skip body hashing, got %+v", clsBody)
	}

	// 4. Go signature with `interface{}` / `struct{ A int }` and `var Default = Config{...}` / `const sep = "a{b"`
	//    MUST NOT break on `{` (Reviewer 24 B2 regression!).
	goSig1 := "func Foo(x interface{}) struct{ A int } {\n\treturn struct{ A int }{A: 1}\n}"
	goSig2 := "func Foo(y interface{}) struct{ A int } {\n\t// comment\n\treturn struct{ A int }{A: 1}\n}"
	goSig3 := "func Foo(x interface{}) struct{ A int } {\n\treturn struct{ A int }{A: 2}\n}"
	if HashAnchorBody(astcore.LangGo, "foo.go", goSig1) != HashAnchorBody(astcore.LangGo, "foo.go", goSig2) {
		t.Fatalf("expected Go func with interface{}/struct{} in signature to hash only body")
	}
	if HashAnchorBody(astcore.LangGo, "foo.go", goSig1) == HashAnchorBody(astcore.LangGo, "foo.go", goSig3) {
		t.Fatalf("expected Go func body literal 1->2 to change hash")
	}
	goVar1 := `var Default = ConfigA{Limit: 10}`
	goVar2 := `var Default = ConfigB{Limit: 10}`
	if HashAnchorBody(astcore.LangGo, "cfg.go", goVar1) == HashAnchorBody(astcore.LangGo, "cfg.go", goVar2) {
		t.Fatalf("expected Go var type ConfigA->ConfigB before `{` to change hash")
	}

	// 5. TS destructured params + object return type MUST hash only body (B2 regression!).
	ts1 := "export function f({ id }: { id: string }): { ok: boolean } {\n  // note\n  return { ok: id.length > 0 };\n}"
	ts2 := "export function f({ id }: { id: string }): { ok: boolean } {\n  return { ok: id.length > 0 }\n}"
	ts3 := "export function f({ id }: { id: string }): { ok: boolean } {\n  return { ok: id.length > 1 };\n}"
	if HashAnchorBody(astcore.LangTypeScript, "f.ts", ts1) != HashAnchorBody(astcore.LangTypeScript, "f.ts", ts2) {
		t.Fatalf("expected TS destructured-param func comment/semicolon edit to keep identical body hash")
	}
	if HashAnchorBody(astcore.LangTypeScript, "f.ts", ts1) == HashAnchorBody(astcore.LangTypeScript, "f.ts", ts3) {
		t.Fatalf("expected TS destructured-param func body change 0->1 to change hash")
	}

	// 6. Python indented class method + string whitespace preservation (" " vs "") (I4 regression!).
	pyIndented1 := "    def sep(self):\n        \"\"\"doc\"\"\"\n        return \" \"\n"
	pyIndented2 := "    def sep(self):\n        return \"\"\n"
	if HashAnchorBody(astcore.LangPython, "sep.py", pyIndented1) == HashAnchorBody(astcore.LangPython, "sep.py", pyIndented2) {
		t.Fatalf("expected Python indented method string literal \" \" vs \"\" to produce distinct hashes")
	}
}

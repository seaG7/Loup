package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave27_AnonymousWildcardMetaVars(t *testing.T) {
	// 1. `$_` must NOT bind across multiple occurrences (`foo($_, $_)` matches `foo(1, 2)`)!
	goSrc := []byte("package p\nfunc f() {\n\tfoo(1, 2)\n\tfoo(3, 3)\n\tcall(a, b, target, c, d)\n}\n")
	r1 := model.RuleSpec{
		ID:      "ANON_SINGLE",
		Kind:    model.RuleASTPattern,
		Lang:    "go",
		Pattern: "foo($_, $_)",
	}
	m1, err := MatchStructuralSource(r1, "p.go", goSrc)
	if err != nil {
		t.Fatalf("MatchStructuralSource failed: %v", err)
	}
	if len(m1) != 2 {
		t.Fatalf("expected foo($_, $_) to match BOTH foo(1, 2) and foo(3, 3), got %d matches", len(m1))
	}

	// 2. `$$$_` and `$$$` must NOT bind across multiple variadic positions (`call($$$_, target, $$$_)`)!
	r2 := model.RuleSpec{
		ID:      "ANON_VARIADIC",
		Kind:    model.RuleASTPattern,
		Lang:    "go",
		Pattern: "call($$$_, target, $$$_)",
	}
	m2, err := MatchStructuralSource(r2, "p.go", goSrc)
	if err != nil {
		t.Fatalf("MatchStructuralSource variadic failed: %v", err)
	}
	if len(m2) != 1 || m2[0].StartLine != 5 {
		t.Fatalf("expected call($$$_, target, $$$_) to match L5 with differing prefix/suffix args, got %+v", m2)
	}
}

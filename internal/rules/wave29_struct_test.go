package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave29_StructRelationalPatternAndAnyCombined(t *testing.T) {
	// Combining `pattern` with `any` must enforce BOTH `pattern` AND at least one entry in `any`.
	rule := model.RuleSpec{
		ID:       "TEST_PATTERN_PLUS_ANY",
		Kind:     model.RuleASTPattern,
		Severity: model.SevAdvisory,
		Lang:     "go",
		Pattern:  `fmt.$FN($ARG)`,
		Any:      []string{`fmt.Println($ARG)`, `fmt.Printf($ARG)`},
		Message:  "matched pattern + any",
	}
	src := []byte("package p\nimport \"fmt\"\nfunc f() {\n\tfmt.Sprintf(\"ok\")\n\tfmt.Println(\"hit\")\n}\n")
	fs := Evaluate([]model.RuleSpec{rule}, EvalContext{
		ChangedFiles: []string{"p.go"},
		RawByPath:    map[string][]byte{"p.go": src},
	})
	if len(fs) != 1 || fs[0].Line != 5 {
		t.Fatalf("expected exactly 1 match on line 5 (fmt.Println), got %+v", fs)
	}
}

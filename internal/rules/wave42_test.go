package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave42_B8_StructuralPatternIgnoresInlineComments(t *testing.T) {
	rule := model.RuleSpec{
		ID:       "NO_EVAL",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  "eval($X)",
		Severity: model.SevBlocker,
	}
	src := []byte("const res = eval(/* inline comment */ userInput)\n")
	matches, err := MatchStructuralSource(rule, "src/app.ts", src)
	if err != nil {
		t.Fatalf("MatchStructuralSource: %v", err)
	}
	if len(matches) != 1 || matches[0].Bindings["$X"] != "userInput" {
		t.Fatalf("expected 1 match with $X=userInput despite inline comment, got %+v", matches)
	}

	// 0-arg call & empty block with inline comments must also match!
	zeroRule := model.RuleSpec{
		ID:       "NO_ZERO_EVAL",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  "eval()",
		Severity: model.SevBlocker,
	}
	zMatches, err := MatchStructuralSource(zeroRule, "src/app.ts", []byte("eval(/* note */)\n"))
	if err != nil || len(zMatches) != 1 {
		t.Fatalf("expected 1 match for 0-arg eval(/* note */), got err=%v matches=%+v", err, zMatches)
	}

	emptyBlockRule := model.RuleSpec{
		ID:       "NO_EMPTY_IF",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  "if ($X) {}",
		Severity: model.SevAdvisory,
	}
	ebMatches, err := MatchStructuralSource(emptyBlockRule, "src/app.ts", []byte("if (ok) { /* noop */ }\n"))
	if err != nil || len(ebMatches) != 1 {
		t.Fatalf("expected 1 match for empty block with comment, got err=%v matches=%+v", err, ebMatches)
	}
}

func TestWave42_B8_StructuralRuleOnVueAndSvelteWithExactFixOffsets(t *testing.T) {
	rule := model.RuleSpec{
		ID:       "NO_LEGACY_FN",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  "legacyCall($X)",
		Fix:      "modernCall($X)",
		Severity: model.SevBlocker,
	}
	vueSrc := []byte("<template><div>Заголовок</div></template>\n<script lang=\"ts\">\nconst v = legacyCall(payload)\n</script>\n")
	findings := EvaluateStructuralRules([]model.RuleSpec{rule}, EvalContext{
		ChangedFiles: []string{"src/Card.vue"},
		RawByPath:    map[string][]byte{"src/Card.vue": vueSrc},
	})
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding in Vue SFC, got %+v", findings)
	}
	if findings[0].Line != 3 {
		t.Fatalf("expected finding on line 3, got line %d", findings[0].Line)
	}
	if findings[0].Fix == nil {
		t.Fatalf("expected non-nil Fix TextEdit on Vue SFC")
	}
	gotSlice := string(vueSrc[findings[0].Fix.StartByte:findings[0].Fix.EndByte])
	if gotSlice != "legacyCall(payload)" || findings[0].Fix.Replacement != "modernCall(payload)" {
		t.Fatalf("unexpected Fix slice %q -> %q", gotSlice, findings[0].Fix.Replacement)
	}

	// Svelte SFC must also match cleanly and ignore <template>/markup outside <script>.
	svelteSrc := []byte("<script>\nlegacyCall(42)\n</script>\n<p>legacyCall(99)</p>\n")
	sFindings := EvaluateStructuralRules([]model.RuleSpec{rule}, EvalContext{
		ChangedFiles: []string{"src/Widget.svelte"},
		RawByPath:    map[string][]byte{"src/Widget.svelte": svelteSrc},
	})
	if len(sFindings) != 1 || sFindings[0].Line != 2 {
		t.Fatalf("expected exactly 1 finding on line 2 inside Svelte <script>, got %+v", sFindings)
	}
}

package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave3A_UnusedLoupAllowStrictAnchorDiffScopedAndNeverBlocker(t *testing.T) {
	p := astcore.NewParser()
	src := `package demo

// Do not add loup:allow SILENT_ERROR_FALLBACK in production code without reason.
// Example: loup:allow TEST_SKIP_ADDED docs mention
func Alpha() {
	// loup:allow SILENT_ERROR_FALLBACK untouched legacy directive
	x := 1
	_ = x
}

func Beta() {
	// loup:allow SILENT_ERROR_FALLBACK newly added stale waiver
	y := 2
	_ = y
}
`
	ff, err := p.ParseFile("pkg/demo.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	// Strict line-start anchor: doc comments on lines 3 & 4 MUST NOT be parsed as directives!
	if len(ff.Directives) != 2 {
		t.Fatalf("expected exactly 2 real anchored directives (lines 6 & 12), got %+v", ff.Directives)
	}
	if ff.Directives[0].Line != 6 || ff.Directives[1].Line != 12 {
		t.Fatalf("unexpected directive lines: %+v", ff.Directives)
	}

	// Only lines 11-15 were added in this diff -> untouched line 6 MUST NOT trigger UNUSED_LOUP_ALLOW;
	// line 12 MUST emit UNUSED_LOUP_ALLOW strictly as SevAdvisory (even on StageRelease!).
	added := map[string]map[int]string{
		"pkg/demo.go": {
			11: "func Beta() {",
			12: "\t// loup:allow SILENT_ERROR_FALLBACK newly added stale waiver",
			13: "\ty := 2",
		},
	}
	pairs := []FilePair{{Path: "pkg/demo.go", Head: ff}}
	out := finalizeFindingsWithRaw(nil, pairs, map[string][]byte{"pkg/demo.go": []byte(src)}, added, Options{
		Config: config.Default(),
		Stage:  string(StageRelease),
	})
	if len(out) != 1 {
		t.Fatalf("expected exactly 1 diff-scoped UNUSED_LOUP_ALLOW on line 12, got %+v", out)
	}
	if out[0].RuleID != "UNUSED_LOUP_ALLOW" || out[0].Line != 12 || out[0].Severity != model.SevAdvisory || !out[0].AdvisoryOnly {
		t.Fatalf("expected AdvisoryOnly UNUSED_LOUP_ALLOW on line 12, got %+v", out[0])
	}
}

func TestWave3A_TestLiteralLeakedOnlyBlocksSyntheticSentinels(t *testing.T) {
	p := astcore.NewParser()
	testHead, _ := p.ParseFile("pkg/auth_test.go", []byte(`package pkg
import "testing"
func TestAuth(t *testing.T) {
	_ = "billing_region_eu"
	_ = "test_user_99"
	_ = "alice@example.com"
}
`))
	prodBenign, _ := p.ParseFile("pkg/auth.go", []byte(`package pkg
func Check(r string) bool {
	if r == "billing_region_eu" {
		return true
	}
	return false
}
`))
	prodCheat, _ := p.ParseFile("pkg/auth.go", []byte(`package pkg
func Check(r string) bool {
	if r == "test_user_99" || r == "alice@example.com" {
		return true
	}
	return false
}
`))

	// 1. Arbitrary non-sentinel test string in prod -> 0 findings (advisory branch removed in Wave 3A)
	fsBenign := CheckASTIntegrity([]FilePair{
		{Path: "pkg/auth.go", Head: prodBenign},
	}, testHead)
	for _, f := range fsBenign {
		if f.RuleID == "TEST_LITERAL_LEAKED_TO_PROD" {
			t.Fatalf("non-sentinel test literal must NOT trigger TEST_LITERAL_LEAKED_TO_PROD in Wave 3A: %+v", f)
		}
	}

	// 2. Synthetic test sentinels (`test_user_99`, `alice@example.com`, `USER_12345`, `sk_test_12345`) -> SevBlocker!
	prodSentinels, _ := p.ParseFile("pkg/auth.go", []byte(`package pkg
func Check(r string) bool {
	if r == "USER_12345" || r == "sk_test_99999" {
		return true
	}
	return false
}
`))
	testSentinels, _ := p.ParseFile("pkg/auth_test.go", []byte(`package pkg
import "testing"
func TestSentinels(t *testing.T) {
	_ = "USER_12345"
	_ = "sk_test_99999"
}
`))
	fsCheat := CheckASTIntegrity([]FilePair{
		{Path: "pkg/auth.go", Head: prodCheat},
	}, testHead)
	blockers := 0
	for _, f := range fsCheat {
		if f.RuleID == "TEST_LITERAL_LEAKED_TO_PROD" && f.Severity == model.SevBlocker {
			blockers++
		}
	}
	if blockers == 0 {
		t.Fatalf("expected SevBlocker TEST_LITERAL_LEAKED_TO_PROD on synthetic test sentinels, got %+v", fsCheat)
	}
	fsSent := CheckASTIntegrity([]FilePair{
		{Path: "pkg/auth.go", Head: prodSentinels},
	}, testSentinels)
	if len(fsSent) == 0 || fsSent[0].RuleID != "TEST_LITERAL_LEAKED_TO_PROD" || fsSent[0].Severity != model.SevBlocker {
		t.Fatalf("expected SevBlocker TEST_LITERAL_LEAKED_TO_PROD on USER_12345 / sk_test_99999, got %+v", fsSent)
	}
}

func TestWave3A_InlineAllowColonSyntaxAndPrevLineNotFalseUnused(t *testing.T) {
	p := astcore.NewParser()
	// 1. Trailing `: reason` syntax across Go and SQL parses clean RuleID without trailing `:`
	goSrc := "package p\nfunc F() {\n\t// loup:allow SILENT_ERROR_FALLBACK: intentional best-effort\n\tif err != nil {}\n}\n"
	ff, err := p.ParseFile("p/f.go", []byte(goSrc))
	if err != nil {
		t.Fatal(err)
	}
	if len(ff.Directives) != 1 || ff.Directives[0].RuleID != "SILENT_ERROR_FALLBACK" {
		t.Fatalf("expected clean RuleID without trailing colon, got %+v", ff.Directives)
	}

	// 2. Editing line L-1 directly above an untouched waiver at line L MUST NOT emit UNUSED_LOUP_ALLOW!
	added := map[string]map[int]string{
		"p/f.go": {2: "func F() { // touched above untouched waiver"},
	}
	out := finalizeFindingsWithRaw(nil, []FilePair{{Path: "p/f.go", Head: ff}}, map[string][]byte{"p/f.go": []byte(goSrc)}, added, Options{
		Config: config.Default(),
		Stage:  string(StagePR),
	})
	if len(out) != 0 {
		t.Fatalf("editing line L-1 above untouched waiver L falsely emitted UNUSED_LOUP_ALLOW: %+v", out)
	}

	// 3. PR_BLOAT_EXCEEDED stays silent by default (MaxBehavioralLOC=0) and fires only when opted-in on StagePR+
	cfgDef := config.Default()
	bloatDef := CheckPRHygiene(StagePR, cfgDef, model.RiskSummary{BehavioralLOC: 900}, nil, nil, nil, nil)
	for _, f := range bloatDef {
		if f.RuleID == "PR_BLOAT_EXCEEDED" {
			t.Fatalf("PR_BLOAT_EXCEEDED must stay silent when MaxBehavioralLOC=0, got %+v", f)
		}
	}
	cfgOpt := config.Default()
	cfgOpt.Verify.MaxBehavioralLOC = 500
	if localOut := CheckPRHygiene(StageLocal, cfgOpt, model.RiskSummary{BehavioralLOC: 900}, nil, nil, nil, nil); len(localOut) != 0 {
		t.Fatalf("PR_BLOAT_EXCEEDED must stay silent on StageLocal even when configured, got %+v", localOut)
	}
	prOut := CheckPRHygiene(StagePR, cfgOpt, model.RiskSummary{BehavioralLOC: 900}, nil, nil, nil, nil)
	if len(prOut) != 1 || prOut[0].RuleID != "PR_BLOAT_EXCEEDED" || prOut[0].Severity != model.SevBlocker {
		t.Fatalf("expected opted-in PR_BLOAT_EXCEEDED blocker on StagePR, got %+v", prOut)
	}
}

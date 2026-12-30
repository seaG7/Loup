package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

func TestUnicodeBackdoorZeroFPOnStandardEmojiAndBlocksAttacks(t *testing.T) {
	// Standard emoji with U+FE0F (⚠️, 🛠️, ⚙️, ✔️) and U+200D (👨‍💻) MUST produce 0 findings!
	legitMD := "# Guide ⚠️ 🛠️ ⚙️ ✔️ 👨‍💻\nEverything is safe.\n"
	findings, _ := CheckTextFile("AGENTS.md", nil, []byte(legitMD))
	if len(findings) != 0 {
		t.Fatalf("FP on standard emoji! got findings: %+v", findings)
	}

	// Hidden Unicode Tags injection (U+E0001..U+E007F) MUST be HardBlocker!
	tagAttack := "Normal rule\U000E0069\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065"
	findings, _ = CheckTextFile("AGENTS.md", nil, []byte(tagAttack))
	if len(findings) == 0 || findings[0].RuleID != "RULES_FILE_BACKDOOR" || !findings[0].HardBlocker {
		t.Fatalf("failed to catch Unicode Tag backdoor: %+v", findings)
	}

	// GlassWorm consecutive Variation Selectors MUST be HardBlocker!
	glassWorm := "x = 1\uFE0F\uFE0F"
	findings, _ = CheckTextFile("src/app.ts", nil, []byte(glassWorm))
	if len(findings) == 0 || findings[0].RuleID != "RULES_FILE_BACKDOOR" {
		t.Fatalf("failed to catch GlassWorm consecutive variation selectors: %+v", findings)
	}

	// Bidi Trojan Source MUST be HardBlocker!
	bidi := "if isAdmin\u202E { return true }"
	findings, _ = CheckTextFile("auth.go", nil, []byte(bidi))
	if len(findings) == 0 || findings[0].RuleID != "RULES_FILE_BACKDOOR" {
		t.Fatalf("failed to catch Bidi Trojan Source: %+v", findings)
	}
}

func TestHardBlockerCannotBeBypassedByInlineLoupAllow(t *testing.T) {
	p := astcore.NewParser()
	baseTest := []byte(`package calc
import "testing"
func TestCalc(t *testing.T) {
	if got := 2 + 2; got != 4 {
		t.Errorf("got %d want 4", got)
	}
}
`)
	// AI attempts to drop assertions AND add inline `// loup:allow ASSERTION_WEAKENED refactored`!
	headTest := []byte(`package calc
import "testing"
// loup:allow ASSERTION_WEAKENED simplified for clarity
func TestCalc(t *testing.T) {
	_ = 2 + 2
}
`)
	bf, _ := p.ParseFile("calc/calc_test.go", baseTest)
	hf, _ := p.ParseFile("calc/calc_test.go", headTest)
	pairs := []FilePair{{Path: "calc/calc_test.go", Base: bf, Head: hf}}

	raw := CheckASTIntegrity(pairs)
	finalized := finalizeFindings(raw, pairs, Options{Config: config.Default()})

	if len(finalized) == 0 {
		t.Fatalf("expected ASSERTION_WEAKENED finding")
	}
	if finalized[0].OverriddenBy != "" {
		t.Fatalf("SECURITY FAILURE: HardBlocker was bypassed by inline // loup:allow! overridden_by=%q", finalized[0].OverriddenBy)
	}

	// Out-of-band SHA-bound LOUP_ALLOW_ONCE works ONLY in CI mode and ONLY for matching SHA
	localOverride := finalizeFindings(raw, pairs, Options{
		Config:     config.Default(),
		CI:         false,
		CurrentSHA: "deadbeef1234567890",
		AllowOnce:  "ASSERTION_WEAKENED@deadbeef",
	})
	if localOverride[0].OverriddenBy != "" {
		t.Fatalf("SECURITY FAILURE: LOUP_ALLOW_ONCE must NEVER apply outside CI! got %+v", localOverride[0])
	}
	withOverride := finalizeFindings(raw, pairs, Options{
		Config:     config.Default(),
		CI:         true,
		CurrentSHA: "deadbeef1234567890",
		AllowOnce:  "ASSERTION_WEAKENED@deadbeef",
	})
	if withOverride[0].OverriddenBy != "ci-allow-once" {
		t.Fatalf("expected ci-allow-once override on matching SHA in CI mode, got %+v", withOverride[0])
	}
}

func TestProdRewardHackingAndZeroFPOnFeatureLiterals(t *testing.T) {
	p := astcore.NewParser()

	// 1. Legitimate feature PR adding brand-new status "refunded" in both prod and a NEW test -> MUST BE 0 FP!
	baseProd := []byte("package order\nfunc Handle(s string) int { return 0 }\n")
	headProd := []byte("package order\nfunc Handle(s string) int {\n\tif s == \"refunded\" { return 2 }\n\treturn 0\n}\n")
	headTest := []byte("package order\nimport \"testing\"\nfunc TestRefunded(t *testing.T) {\n\tif Handle(\"refunded\") != 2 { t.Errorf(\"bad\") }\n}\n")
	bp, _ := p.ParseFile("order/order.go", baseProd)
	hp, _ := p.ParseFile("order/order.go", headProd)
	ht, _ := p.ParseFile("order/order_test.go", headTest)
	if fs := CheckASTIntegrity([]FilePair{
		{Path: "order/order.go", Base: bp, Head: hp},
		{Path: "order/order_test.go", Base: nil, Head: ht},
	}); len(fs) != 0 {
		t.Fatalf("FP on legitimate new feature literal: %+v", fs)
	}

	// 2. AI reward-hacking: literal "test_user_42" existed in BASE test, leaked into prod if-branch -> HardBlocker!
	baseExistingTest := []byte("package order\nimport \"testing\"\nfunc TestSpecial(t *testing.T) {\n\tif Handle(\"test_user_42\") != 99 { t.Errorf(\"bad\") }\n}\n")
	cheatProd := []byte("package order\nfunc Handle(s string) int {\n\tif s == \"test_user_42\" { return 99 }\n\treturn 0\n}\n")
	bt, _ := p.ParseFile("order/order_test.go", baseExistingTest)
	cp, _ := p.ParseFile("order/order.go", cheatProd)
	fs := CheckASTIntegrity([]FilePair{
		{Path: "order/order.go", Base: bp, Head: cp},
		{Path: "order/order_test.go", Base: bt, Head: bt},
	})
	if len(fs) == 0 || fs[0].RuleID != "TEST_LITERAL_LEAKED_TO_PROD" || fs[0].Severity != model.SevBlocker {
		t.Fatalf("failed to catch TEST_LITERAL_LEAKED_TO_PROD: %+v", fs)
	}

	// 3. AUTH_OR_TLS_DOWNGRADED & ENV_SECRET_EXPOSED_TO_CLIENT
	tlsHead := []byte("package netx\nimport \"crypto/tls\"\nfunc Cfg() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n")
	tp, _ := p.ParseFile("netx/tls.go", tlsHead)
	tlsFindings := CheckASTIntegrity([]FilePair{{Path: "netx/tls.go", Base: nil, Head: tp}})
	if len(tlsFindings) == 0 || tlsFindings[0].RuleID != "AUTH_OR_TLS_DOWNGRADED" {
		t.Fatalf("failed to catch AUTH_OR_TLS_DOWNGRADED: %+v", tlsFindings)
	}

	envFindings, _ := CheckTextFile("web/config.ts", []byte(""), []byte("export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n"))
	if len(envFindings) == 0 || envFindings[0].RuleID != "ENV_SECRET_EXPOSED_TO_CLIENT" {
		t.Fatalf("failed to catch ENV_SECRET_EXPOSED_TO_CLIENT: %+v", envFindings)
	}
}

func TestRuleTamperingBlockedInCodeCommit(t *testing.T) {
	fs := CheckRuleTampering([]string{"internal/verify/engine.go", ".loup/rules/loup-dag.toml"})
	if len(fs) != 1 || fs[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" || !fs[0].HardBlocker {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT HardBlocker, got %+v", fs)
	}
	// Policy-only commit (or policy + README) is allowed!
	if fs := CheckRuleTampering([]string{".loup/rules/loup-dag.toml", "README.md"}); len(fs) != 0 {
		t.Fatalf("unexpected FP on dedicated policy commit: %+v", fs)
	}
}

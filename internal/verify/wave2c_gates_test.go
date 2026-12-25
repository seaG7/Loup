package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave2C_BuiltinTaintDefaultOffOptInOnAndSASTSuppression(t *testing.T) {
	// Legacy loup.toml `builtin_taint` key stays backward-compatible (accepted silently after Kill-Switch removal)
	// and tampering with loup.toml during a code commit is still blocked!
	cfg := config.Default()
	cfg.Verify.BuiltinTaint = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("legacy builtin_taint must remain valid in config: %v", err)
	}
	baseTOML := []byte("[verify]\nbuiltin_taint = true\n")
	headTOML := []byte("[verify]\nbuiltin_taint = false\n")
	tamp := CheckRuleTamperingWithTOML([]string{"loup.toml", "api/api.go"}, baseTOML, headTOML)
	if len(tamp) == 0 || tamp[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT when toggling loup.toml with code edit, got %+v", tamp)
	}
}

func TestWave2C_PlaceholderPersonaExemptionAndUIOptInGate(t *testing.T) {
	// Placeholder persona: fires on prod literal; 0 FP on comments, trailing comments, examples/, OpenAPI example:, slop_code.go
	added := map[string]map[int]string{
		"app/user.go":      {5: `const defaultName = "Sarah Chen"`},
		"app/comment.go":   {3: `// e.g. "Jane Doe" for illustration`},
		"app/trailing.go":  {4: `name := u.Name // e.g. "Jane Doe"`},
		"api/openapi.yaml": {9: `example: Acme Corp`},
		"examples/demo.go": {2: `const org = "Acme Corp"`},
		"verify/slop_x.go": {4: `"sarah chen", "jane doe"`},
		"app/user_test.go": {8: `name := "Sarah Chen"`},
	}
	findings := CheckCodeSlop(nil, nil, added, nil, false)
	if len(findings) != 1 || findings[0].RuleID != "PLACEHOLDER_PERSONA_IN_PROD" || findings[0].File != "app/user.go" {
		t.Fatalf("expected exactly 1 PLACEHOLDER_PERSONA_IN_PROD in app/user.go, got %+v", findings)
	}
}

func TestWave2D_ApplyDemotedAdvisoriesNeverSuppressesBlockers(t *testing.T) {
	in := []model.Finding{
		{RuleID: "NOISY_ADVISORY", Severity: model.SevAdvisory, File: "a.go", Line: 1},
		{RuleID: "KEEP_ADVISORY", Severity: model.SevAdvisory, File: "a.go", Line: 2},
		{RuleID: "RAW_SECRET_IN_CODE", Severity: model.SevBlocker, HardBlocker: true, File: "a.go", Line: 3},
		{RuleID: "TEST_DELETED", Severity: model.SevBlocker, File: "a.go", Line: 4},
		{RuleID: "NOISY_ADVISORY", Severity: model.SevBlocker, File: "a.go", Line: 5},
		{RuleID: "PROD_STUB_PLACEHOLDER", Severity: model.SevAdvisory, File: "a.go", Line: 6}, // workflow-hygiene blocker even if advisory!
	}
	demoted := []string{"NOISY_ADVISORY", "RAW_SECRET_IN_CODE", "TEST_DELETED", "PROD_STUB_PLACEHOLDER"}
	out, _ := applyDemotedAdvisories(nil, false, demoted, in)
	if len(out) != 5 {
		t.Fatalf("expected ONLY the SevAdvisory NOISY_ADVISORY to be suppressed (5 remaining), got %d: %+v", len(out), out)
	}
	for _, f := range out {
		if f.RuleID == "NOISY_ADVISORY" && f.Severity == model.SevAdvisory {
			t.Fatalf("demoted advisory was not suppressed: %+v", f)
		}
	}
}

package analytics

import "testing"

func TestWave46_B2_AdaptHighRecallAutoApplyAndSlowVerifyPhase(t *testing.T) {
	rep := BuildAdaptRecommendations(AdaptInput{
		RunsDir:  ".git/loup",
		CacheDir: ".git/loup",
		Gain: GainSummary{
			RecallByClass: map[string]int{
				"pytest": 900,
				"go test": 600,
			},
		},
		AlreadyAutoWrapExcluded: map[string]bool{
			"go test": true,
		},
		VerifyPhaseP95Ms: map[string]int{
			"verify_cst": 280,
			"verify_ast": 40,
		},
	})
	sawRecallPytest := false
	sawRecallGo := false
	sawSlowCST := false
	for _, r := range rep.Recommendations {
		switch r.ID {
		case "wrap:recall:pytest":
			sawRecallPytest = true
			if !r.SafeAutoApply {
				t.Fatalf("expected high_recall_class SafeAutoApply=true, got %+v", r)
			}
		case "wrap:recall:go test":
			sawRecallGo = true
		case "verify:slow_phase:verify_cst":
			sawSlowCST = true
			if r.Kind != "slow_verify_phase" || r.SafeAutoApply {
				t.Fatalf("unexpected slow_verify_phase rec: %+v", r)
			}
		}
	}
	if !sawRecallPytest || sawRecallGo || !sawSlowCST {
		t.Fatalf("unexpected adapt recommendations: sawRecallPytest=%v sawRecallGo=%v sawSlowCST=%v recs=%+v",
			sawRecallPytest, sawRecallGo, sawSlowCST, rep.Recommendations)
	}
}

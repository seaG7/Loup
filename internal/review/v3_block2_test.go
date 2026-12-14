package review

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block2ReviewWalkthroughDeltasSplitSARIFAndGitHub(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte("package a\nfunc Process(x int) int {\n\tif x < 0 { return 0 }\n\tif x == 0 { return 0 }\n\treturn x\n}\n")
	headSrc := []byte("package a\nimport \"os\"\nfunc Process(x int) int {\n\tgo func() { _ = os.WriteFile(\"x\", nil, 0o644) }()\n\treturn x * 2\n}\nfunc Helper() {}\n")
	bf, _ := p.ParseFile("internal/a/proc.go", baseSrc)
	hf, _ := p.ParseFile("internal/a/proc.go", headSrc)

	changes := []gitrepo.FileChange{
		{Path: "internal/a/proc.go", Kind: gitrepo.ChangeModified},
		{Path: "internal/a/extra.go", Kind: gitrepo.ChangeAdded},
		{Path: "internal/b/svc.go", Kind: gitrepo.ChangeAdded},
		{Path: "internal/b/repo.go", Kind: gitrepo.ChangeAdded},
	}
	findings := []model.Finding{
		{
			RuleID:   "TAINT_SQL_OR_CMD_INJECTION",
			Category: "agent-sec",
			Severity: model.SevBlocker,
			File:     "internal/a/proc.go",
			Line:     4,
			Message:  "Direct HTTP input flows into SQL query",
			FixHint:  "Use parameterized query",
			Fix: &model.TextEdit{
				File:        "internal/a/proc.go",
				StartByte:   10,
				EndByte:     20,
				Replacement: "db.Query(\"SELECT 1\", id)",
			},
		},
	}

	pkt := BuildWithOptions(changes,
		map[string]*astcore.FileFacts{"internal/a/proc.go": bf},
		map[string]*astcore.FileFacts{"internal/a/proc.go": hf},
		findings, nil,
		BuildOptions{
			NumStatByFile: map[string]int{
				"internal/a/proc.go":  250,
				"internal/a/extra.go": 100,
				"internal/b/svc.go":   120,
				"internal/b/repo.go":  90,
			},
			BaseRawByPath: map[string][]byte{"internal/a/proc.go": baseSrc},
			HeadRawByPath: map[string][]byte{"internal/a/proc.go": headSrc},
		},
	)

	// 1. Per-symbol walkthrough populated on Item
	var sawWalk bool
	for _, it := range pkt.Items {
		if it.Path == "internal/a/proc.go" && len(it.Walkthrough) >= 2 {
			sawWalk = true
		}
	}
	if !sawWalk {
		t.Fatalf("expected per-symbol Walkthrough on internal/a/proc.go, got: %+v", pkt.Items)
	}

	// 2. AST Behavioral Deltas (guard_removed + concurrency_delta + side_effect_added)
	deltaKinds := make(map[string]bool)
	for _, d := range pkt.BehavioralDeltas {
		deltaKinds[d.Kind] = true
	}
	if !deltaKinds["concurrency_delta"] || !deltaKinds["side_effect_added"] {
		t.Fatalf("expected concurrency_delta & side_effect_added, got: %+v", pkt.BehavioralDeltas)
	}
	// 2b. P1-9 Red-Team Regression: DeliveryRisk MUST reflect BehavioralDeltas!
	if pkt.DeliveryRisk < 3 {
		t.Fatalf("expected DeliveryRisk >= 3 with blockers & behavioral deltas, got: %d", pkt.DeliveryRisk)
	}

	// 3. Deterministic PR Split Suggestions when BehavioralLOC > 400
	if len(pkt.SplitSuggestions) < 2 {
		t.Fatalf("expected >= 2 PR SplitSuggestions for >400 BehavioralLOC across 2 domains, got: %+v", pkt.SplitSuggestions)
	}

	// 4. Native SARIF 2.1.0 with partialFingerprints & fixes[]
	sarif := BuildSARIF210(findings, "0.3.0-dev")
	sarifJSON, _ := json.Marshal(sarif)
	if !strings.Contains(string(sarifJSON), `"partialFingerprints"`) || !strings.Contains(string(sarifJSON), `"artifactChanges"`) {
		t.Fatalf("SARIF 2.1.0 missing partialFingerprints or fixes[]: %s", string(sarifJSON))
	}

	// 5. GitHub Inline Review JSON with REQUEST_CHANGES + suggestion block
	gh := BuildGitHubInlineReview(findings, model.RiskSummary{Tier: "high", Score: 70}, 4)
	if gh.Event != "REQUEST_CHANGES" || len(gh.Comments) != 1 || !strings.Contains(gh.Comments[0].Body, "```suggestion") {
		t.Fatalf("unexpected GitHub inline review payload: %+v", gh)
	}

	// 6. P1-12 Red-Team Regression: 0 findings SARIF MUST emit `"results":[]` (NEVER `null`!)
	emptySarif, _ := json.Marshal(BuildSARIF210(nil, "0.3.0-dev"))
	if strings.Contains(string(emptySarif), `"results":null`) || !strings.Contains(string(emptySarif), `"results":[]`) {
		t.Fatalf("P1-12 regression: empty SARIF emitted null results: %s", string(emptySarif))
	}
}

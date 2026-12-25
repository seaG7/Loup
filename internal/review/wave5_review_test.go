package review

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave5C_NoisyDeltasCutAdditiveExportNoPenaltyAndTriageCap(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte("package svc\nimport \"fmt\"\nfunc Existing() { fmt.Println(\"ok\") }\n")
	headSrc := []byte("package svc\nimport (\n\t\"fmt\"\n\t\"strings\"\n\t\"strconv\"\n\t\"sort\"\n)\nfunc Existing() { fmt.Println(strings.TrimSpace(strconv.Itoa(1))); sort.Ints(nil) }\nfunc NewHelperA() {}\nfunc NewHelperB() {}\nfunc NewHelperC() {}\n")
	bf, _ := p.ParseFile("internal/svc/a.go", baseSrc)
	hf, _ := p.ParseFile("internal/svc/a.go", headSrc)

	ch := []gitrepo.FileChange{{Path: "internal/svc/a.go", Kind: gitrepo.ChangeModified}}
	pktAdd := BuildWithOptions(ch,
		map[string]*astcore.FileFacts{"internal/svc/a.go": bf},
		map[string]*astcore.FileFacts{"internal/svc/a.go": hf},
		nil, nil,
		BuildOptions{
			Risk:               model.RiskSummary{Tier: "critical", Score: 85},
			NumStatByFile:      map[string]int{"internal/svc/a.go": 500},
			BaseRawByPath:      map[string][]byte{"internal/svc/a.go": baseSrc},
			HeadRawByPath:      map[string][]byte{"internal/svc/a.go": headSrc},
			HotspotScoreByFile: map[string]float64{"internal/svc/a.go": 30.0},
		},
	)

	// 1. dependency_delta & error_handling_ast must NOT appear in BehavioralDeltas
	for _, d := range pktAdd.BehavioralDeltas {
		if d.Kind == "dependency_delta" || d.Kind == "error_handling_ast" {
			t.Errorf("removed noisy behavioral delta %q still emitted: %+v", d.Kind, d)
		}
	}

	// 2. Purely additive exports must NOT add DeliveryRisk penalty compared to no surface delta
	pktNoExp := BuildWithOptions(ch,
		map[string]*astcore.FileFacts{"internal/svc/a.go": bf},
		map[string]*astcore.FileFacts{"internal/svc/a.go": bf},
		nil, nil,
		BuildOptions{
			Risk:               model.RiskSummary{Tier: "critical", Score: 85},
			NumStatByFile:      map[string]int{"internal/svc/a.go": 500},
			HotspotScoreByFile: map[string]float64{"internal/svc/a.go": 30.0},
		},
	)
	if pktAdd.DeliveryRisk != pktNoExp.DeliveryRisk {
		t.Errorf("purely additive exports should not increase DeliveryRisk: withAdded=%d without=%d", pktAdd.DeliveryRisk, pktNoExp.DeliveryRisk)
	}

	// 3. PR with 0 blockers and 0 breaking changes must NEVER exceed quick-scan
	if pktAdd.HumanReviewTier == "recommended" {
		t.Errorf("PR with 0 blockers and 0 breaking changes must not exceed quick-scan, got %q (%v)", pktAdd.HumanReviewTier, pktAdd.HumanReviewReasons)
	}
}

func TestWave5C_GitHubInlineReviewZeroAdvisoriesAndCap10Blockers(t *testing.T) {
	var findings []model.Finding
	// 5 advisories -> must yield 0 inline comments!
	for i := 1; i <= 5; i++ {
		findings = append(findings, model.Finding{
			RuleID:   fmt.Sprintf("ADV_%d", i),
			Severity: model.SevAdvisory,
			File:     "internal/a/f.go",
			Line:     i,
			Message:  "advisory note",
		})
	}
	ghAdvOnly := BuildGitHubInlineReview(findings, model.RiskSummary{Tier: "low", Score: 10}, 1)
	if len(ghAdvOnly.Comments) != 0 {
		t.Fatalf("Wave 5 Exit Gate: expected 0 inline comments for advisories, got %d (%+v)", len(ghAdvOnly.Comments), ghAdvOnly.Comments)
	}
	if ghAdvOnly.Event != "COMMENT" {
		t.Fatalf("expected COMMENT event for advisory-only findings, got %q", ghAdvOnly.Event)
	}

	// Add 14 blockers -> strictly capped at 10 inline comments, 4 overflow into Body
	for i := 1; i <= 14; i++ {
		findings = append(findings, model.Finding{
			RuleID:   fmt.Sprintf("BLK_%02d", i),
			Severity: model.SevBlocker,
			File:     "internal/a/f.go",
			Line:     i,
			Message:  "blocker issue",
			FixHint:  "fix it",
		})
	}
	ghBlk := BuildGitHubInlineReview(findings, model.RiskSummary{Tier: "high", Score: 75}, 1)
	if ghBlk.Event != "REQUEST_CHANGES" {
		t.Fatalf("expected REQUEST_CHANGES when blockers exist, got %q", ghBlk.Event)
	}
	if len(ghBlk.Comments) != 10 {
		t.Fatalf("expected blocker inline comments capped at 10, got %d", len(ghBlk.Comments))
	}
	for _, c := range ghBlk.Comments {
		if strings.Contains(c.Body, "ADVISORY") {
			t.Errorf("inline comment must never contain advisory: %s", c.Body)
		}
	}
	if !strings.Contains(ghBlk.Body, "BLK_11") {
		t.Errorf("expected overflow blocker BLK_11 in review Body, got:\n%s", ghBlk.Body)
	}
}

func TestWave5C_30SecondMarkdownSummaryOn20FilePR(t *testing.T) {
	var changes []gitrepo.FileChange
	numStat := make(map[string]int)
	for i := 1; i <= 15; i++ {
		p := fmt.Sprintf("internal/mod%02d/svc.go", i)
		changes = append(changes, gitrepo.FileChange{Path: p, Kind: gitrepo.ChangeModified})
		numStat[p] = 18
	}
	for i := 1; i <= 5; i++ {
		p := fmt.Sprintf("gen/pb%02d.pb.go", i)
		changes = append(changes, gitrepo.FileChange{Path: p, Kind: gitrepo.ChangeModified})
		numStat[p] = 120
	}

	baseFacts := map[string]*astcore.FileFacts{
		"internal/mod01/svc.go": {
			Path:    "internal/mod01/svc.go",
			Symbols: []astcore.SymbolDecl{{Name: "Execute", Kind: "func", Exported: true, Signature: "func Execute(id string) error"}},
		},
	}
	headFacts := map[string]*astcore.FileFacts{
		"internal/mod01/svc.go": {
			Path:    "internal/mod01/svc.go",
			Symbols: []astcore.SymbolDecl{{Name: "Execute", Kind: "func", Exported: true, Signature: "func Execute(ctx context.Context, id string) error"}},
		},
	}
	findings := []model.Finding{
		{RuleID: "SECRET_HARDCODED", Severity: model.SevBlocker, File: "internal/mod01/svc.go", Line: 12, Message: "hardcoded API key", FixHint: "Move key to env var"},
		{RuleID: "DOC_DRIFT", Severity: model.SevAdvisory, File: "internal/mod02/svc.go", Line: 5, Message: "stale doc"},
		{RuleID: "DOC_DRIFT", Severity: model.SevAdvisory, File: "internal/mod03/svc.go", Line: 7, Message: "stale doc"},
		{RuleID: "PROD_DEBUG_LEFTOVER", Severity: model.SevBlocker, OverriddenBy: "loup:allow", File: "internal/mod04/svc.go", Line: 9, Message: "waived"},
	}

	pkt := BuildWithOptions(changes, baseFacts, headFacts, findings, nil, BuildOptions{
		Risk:          model.RiskSummary{Tier: "medium", Score: 45},
		NumStatByFile: numStat,
		DiffMermaid:   "flowchart LR\n  mod01 --> mod02",
	})
	pkt.BehavioralDeltas = []BehavioralDeltaItem{
		{File: "internal/mod01/svc.go", Line: 20, Kind: "risk_param", Detail: "`timeout`: `5s` -> `30s`"},
	}

	md := pkt.FormatMarkdownWithBudget(2500)
	if len(md) > 2500*4+200 {
		t.Errorf("summary exceeded 2500-token budget: %d chars", len(md))
	}

	// Verify 30-second hierarchy ordering & BEFORE -> AFTER signature in Markdown
	mustOrder := []string{
		"**Triage:**",
		"### Verification Blockers",
		"### External Surface Delta",
		"func Execute(id string) error` -> `func Execute(ctx context.Context, id string) error",
		"### Behavioral Deltas",
		"### Diff & Blast Radius",
		"### Suggested Reading Order",
		"<details><summary>Advisories (2)</summary>",
		"<details><summary>Mechanical / Generated Files (5)</summary>",
		"<details><summary>Waiver &amp; Baseline Audit (1)</summary>",
	}
	prevIdx := -1
	for _, marker := range mustOrder {
		idx := strings.Index(md, marker)
		if idx < 0 {
			t.Fatalf("missing expected 30s review marker %q in:\n%s", marker, md)
		}
		if idx <= prevIdx {
			t.Errorf("marker %q appeared out of 30s hierarchy order (idx=%d <= prev=%d)", marker, idx, prevIdx)
		}
		prevIdx = idx
	}

	// Count visible lines (excluding collapsed <details> bodies) — target ~40-60 lines on a 20-file PR
	visibleLines := 0
	inDetails := false
	for _, ln := range strings.Split(md, "\n") {
		if strings.HasPrefix(ln, "<details>") {
			visibleLines++ // <summary> line itself is visible
			inDetails = true
			continue
		}
		if strings.HasPrefix(ln, "</details>") {
			inDetails = false
			continue
		}
		if !inDetails && strings.TrimSpace(ln) != "" {
			visibleLines++
		}
	}
	if visibleLines > 65 {
		t.Errorf("Wave 5 Exit Gate: expected <= 65 visible non-empty lines on a 20-file PR, got %d:\n%s", visibleLines, md)
	}
}

func TestWave5C_MarkdownTruncationBalancesDetailsAndDeletionSuggestionCRLF(t *testing.T) {
	// 1. Forced truncation inside <details> must auto-close </details> and stay valid UTF-8
	var advisories []model.Finding
	for i := 1; i <= 15; i++ {
		advisories = append(advisories, model.Finding{
			RuleID:   fmt.Sprintf("ADV_%02d", i),
			Severity: model.SevAdvisory,
			File:     "internal/mod/service.go",
			Line:     i * 10,
			Message:  strings.Repeat("detailed advisory explanation — ", 6),
		})
	}
	pkt := &Packet{
		Items:         []Item{{Path: "internal/mod/service.go", Kind: "M", Bucket: BucketCoreLogic, Reason: "logic"}},
		Advisories:    advisories,
		AdvisoryCount: len(advisories),
	}
	truncated := pkt.FormatMarkdownWithBudget(350) // forces truncation right inside <details>
	if !utf8.ValidString(truncated) {
		t.Fatalf("truncated Markdown produced invalid UTF-8")
	}
	if strings.Count(truncated, "<details>") != strings.Count(truncated, "</details>") {
		t.Fatalf("truncated Markdown left unclosed <details> tag:\n%s", truncated)
	}

	// 2. Intra-line deletion blocker autofix (e.g. `.only` removal) on CRLF file must emit clean ```suggestion block
	crlfSrc := []byte("import { describe, it } from 'vitest';\r\nit.only('works', () => {});\r\n")
	lfSrc := strings.ReplaceAll(string(crlfSrc), "\r\n", "\n")
	delStart := strings.Index(lfSrc, ".only")
	delEnd := delStart + len(".only")
	delFindings := []model.Finding{{
		RuleID:   "TEST_ONLY_ADDED",
		Severity: model.SevBlocker,
		File:     "src/app.test.ts",
		Line:     2,
		Message:  "Focused .only test skips suite",
		FixHint:  "Remove .only",
		Fix: &model.TextEdit{
			File:        "src/app.test.ts",
			StartByte:   delStart,
			EndByte:     delEnd,
			Replacement: "",
		},
	}}
	gh := BuildGitHubInlineReviewScoped(delFindings, model.RiskSummary{Tier: "medium", Score: 40}, 1,
		map[string][]byte{"src/app.test.ts": crlfSrc},
		map[string]map[int]bool{"src/app.test.ts": {2: true}},
	)
	if len(gh.Comments) != 1 {
		t.Fatalf("expected 1 inline blocker comment, got %d", len(gh.Comments))
	}
	if !strings.Contains(gh.Comments[0].Body, "```suggestion\nit('works', () => {});\n```") {
		t.Errorf("expected CRLF-safe deletion suggestion block, got:\n%s", gh.Comments[0].Body)
	}
}

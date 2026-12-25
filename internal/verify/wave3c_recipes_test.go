package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave3C_BlockerRecipesCoverAllActiveBlockers(t *testing.T) {
	ids := ActiveBlockerRuleIDs()
	if len(ids) < 50 {
		t.Fatalf("expected >= 50 active blocker recipes registered, got %d", len(ids))
	}
	for _, id := range ids {
		r, ok := LookupBlockerRecipe(id)
		if !ok || strings.TrimSpace(r.Action) == "" || strings.TrimSpace(r.NoBypassNote) == "" {
			t.Errorf("blocker rule %q missing non-empty 1-step recipe or NoBypassNote: %+v", id, r)
		}
		act := FormatBlockerAction(id, "", true)
		if !strings.Contains(act, "Do NOT add // loup:allow") {
			t.Errorf("FormatBlockerAction(%q, noBypass=true) missing no-bypass warning: %q", id, act)
		}
	}
	// Independent check: critical dynamic/adapter/UI/prefix blocker IDs MUST resolve in LookupBlockerRecipe.
	requiredExternalIDs := []string{
		"ADAPTER_EXECUTION_FAILED",
		"AST_GREP_MISSING",
		"RULE_FIXTURE_FAILED",
		"UI_MICRO_PILL_BADGE",
		"UI_EMOJI_AS_ICON",
		"UI_GRADIENT_TEXT_HEADING",
		"CUSTOM:dag-layer-isolation",
		"ASTGREP:no-raw-sql",
		"WORKTREE:overlap",
	}
	for _, id := range requiredExternalIDs {
		if r, ok := LookupBlockerRecipe(id); !ok || strings.TrimSpace(r.Action) == "" {
			t.Errorf("required blocker rule %q failed LookupBlockerRecipe", id)
		}
	}
	// Verify every BuiltInAutoFix blocker rule also has a registered recipe.
	for _, id := range BuiltInAutoFixRuleIDs() {
		if id == "UNUSED_LOUP_ALLOW" {
			continue // permanently SevAdvisory
		}
		if r, ok := LookupBlockerRecipe(id); !ok || strings.TrimSpace(r.Action) == "" {
			t.Errorf("autofix blocker rule %q missing LookupBlockerRecipe entry", id)
		}
	}
}

func TestWave3C_AgentFixPacketV2BlockersOnlyAndBoundedSnippet(t *testing.T) {
	// 1. 0 blockers + N advisories -> verdict: "pass", items: [], advisory_count: N
	passRep := &Report{
		BaseRef:       "main",
		HeadRef:       "HEAD",
		Stage:         StagePR,
		BlockerCount:  0,
		AdvisoryCount: 3,
		ExitCode:      model.ExitOK,
		Findings: []model.Finding{
			{RuleID: "DEPRECATED_SYMBOL_USED", Severity: model.SevAdvisory, File: "a.go", Line: 5, Message: "deprecated"},
			{RuleID: "UNUSED_LOUP_ALLOW", Severity: model.SevAdvisory, File: "a.go", Line: 9, Message: "unused"},
			{RuleID: "MEMORY_ANCHOR_STALE", Severity: model.SevAdvisory, File: "a.go", Line: 12, Message: "stale"},
		},
	}
	passPkt := BuildAgentFixPacket(passRep, "loup check --format agent")
	if passPkt.SchemaVersion != 2 || passPkt.Verdict != "pass" || len(passPkt.Items) != 0 || passPkt.AdvisoryCount != 3 || passPkt.AutoFixCmd != "" {
		t.Fatalf("expected clean v2 pass packet with items=[] and advisory_count=3, got %+v", passPkt)
	}

	// 2. Active blocker + autofix + long line -> recipe_step, bypass_blocked, autofixable_count, auto_fix_cmd, snippet <= 240 bytes
	longLine := "package app\nfunc Run() {\n\tsecret := \"" + strings.Repeat("A", 300) + "\"\n\t_ = secret\n}\n"
	blockRep := &Report{
		BaseRef:       "main",
		HeadRef:       "HEAD",
		Stage:         StagePR,
		BlockerCount:  1,
		AdvisoryCount: 1,
		ExitCode:      model.ExitBlocker,
		HeadRawByPath: map[string][]byte{"app/run.go": []byte(longLine)},
		Findings: []model.Finding{
			{
				RuleID:      "RAW_SECRET_IN_CODE",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        "app/run.go",
				Line:        3,
				Message:     "hardcoded key",
				Fix:         &model.TextEdit{File: "app/run.go", StartByte: 0, EndByte: 1, Replacement: ""},
			},
			{
				RuleID:   "UNUSED_LOUP_ALLOW",
				Severity: model.SevAdvisory,
				File:     "app/run.go",
				Line:     2,
				Message:  "unused waiver",
			},
		},
	}
	blockPkt := BuildAgentFixPacket(blockRep, "loup check --format agent")
	if blockPkt.Verdict != "block" || len(blockPkt.Items) != 1 || blockPkt.AutofixableCount != 1 || blockPkt.AutoFixCmd != "loup check --fix" {
		t.Fatalf("unexpected v2 block packet header: %+v", blockPkt)
	}
	it := blockPkt.Items[0]
	if !it.BypassBlocked || it.RecipeStep == "" || !strings.Contains(it.RecipeStep, "Do NOT add // loup:allow") {
		t.Fatalf("expected recipe_step + bypass_blocked on blocker item, got %+v", it)
	}
	if len(it.CodeSnippet) == 0 || len(it.CodeSnippet) > 240 {
		t.Fatalf("expected 1..240 byte code_snippet, got len=%d: %q", len(it.CodeSnippet), it.CodeSnippet)
	}
}

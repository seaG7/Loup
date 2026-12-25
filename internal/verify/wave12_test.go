package verify

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave12ThreeTierOverrideAndUnusedAllow(t *testing.T) {
	cfg := config.Default()
	cfg.Verify.Blockers = "strict"
	cfg.Verify.DisabledRules = []string{"RAW_SECRET_IN_CODE", "TEST_SKIP_ADDED", "SILENT_ERROR_FALLBACK"}

	pairs := []FilePair{
		{
			Path: "app/service.go",
			Head: &astcore.FileFacts{
				Path: "app/service.go",
				Directives: []astcore.Directive{
					{Kind: "allow", RuleID: "RAW_SECRET_IN_CODE", Reason: "bypass", Line: 5},
					{Kind: "allow", RuleID: "TEST_SKIP_ADDED", Reason: "bypass", Line: 10},
					{Kind: "allow", RuleID: "SILENT_ERROR_FALLBACK", Reason: "stale", Line: 30},
				},
			},
		},
	}

	raw := []model.Finding{
		{RuleID: "RAW_SECRET_IN_CODE", Severity: model.SevBlocker, HardBlocker: true, File: "app/service.go", Line: 6, Message: "secret"},
		{RuleID: "TEST_SKIP_ADDED", Severity: model.SevBlocker, NoInlineWaiver: true, File: "app/service.go", Line: 11, Message: "skip"},
		{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevBlocker, File: "app/service.go", Line: 20, Message: "silent"},
	}

	// 1. disabled_rules: Tier A HardBlocker MUST survive; Tier B & Tier C are honored (filtered out) by disabled_rules!
	out := FinalizeFindings(raw, pairs, Options{Config: cfg, Stage: string(StageMergeQueue)})
	byRule := make(map[string]model.Finding)
	for _, f := range out {
		byRule[f.RuleID] = f
	}
	if f, exists := byRule["RAW_SECRET_IN_CODE"]; !exists || f.OverriddenBy != "" {
		t.Fatalf("Tier A HardBlocker was bypassed by disabled_rules/inline allow: %+v", byRule)
	}
	if _, exists := byRule["TEST_SKIP_ADDED"]; exists {
		t.Fatalf("Tier B NoInlineWaiver should honor explicit config disabled_rules, got %+v", byRule["TEST_SKIP_ADDED"])
	}
	if _, exists := byRule["SILENT_ERROR_FALLBACK"]; exists {
		t.Fatalf("Tier C should honor disabled_rules, got %+v", byRule["SILENT_ERROR_FALLBACK"])
	}
	// Wave 3A: Stale inline allow on line 30 emits UNUSED_LOUP_ALLOW strictly as SevAdvisory (NEVER escalated to Blocker on merge_queue/release)!
	unused, ok := byRule["UNUSED_LOUP_ALLOW"]
	if !ok || unused.Severity != model.SevAdvisory || !unused.AdvisoryOnly || unused.Line != 30 {
		t.Fatalf("expected AdvisoryOnly UNUSED_LOUP_ALLOW on line 30 at merge_queue, got %+v", unused)
	}

	// 2. Without disabled_rules: Tier B TEST_SKIP_ADDED MUST resist inline `// loup:allow`!
	cfgClean := config.Default()
	out2 := FinalizeFindings([]model.Finding{raw[1]}, pairs, Options{Config: cfgClean, Stage: string(StagePR)})
	if len(out2) == 0 || out2[0].OverriddenBy != "" {
		t.Fatalf("Tier B NoInlineWaiver was bypassed by inline // loup:allow: %+v", out2)
	}
}

func TestWave12BaselineFingerprintSwapImmunityAndHardBlockerProtection(t *testing.T) {
	oldSrc := map[string][]byte{
		"a.go": []byte("package a\nfunc Foo() {\n\tif err != nil {}\n}\n"),
	}
	oldFindings := []model.Finding{
		{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevBlocker, File: "a.go", Line: 3, Message: "Empty error handler in Foo"},
		{RuleID: "RAW_SECRET_IN_CODE", Severity: model.SevBlocker, HardBlocker: true, File: "a.go", Line: 4, Message: "AWS key leaked"},
	}
	bl := BuildBaselineFromFindings(oldFindings, oldSrc)
	if len(bl.Fingerprints) != 1 {
		t.Fatalf("HardBlocker MUST NOT enter baseline.json, expected 1 fingerprint, got %+v", bl.Fingerprints)
	}

	// Same finding shifted down by 2 lines -> suppressed; NEW different line in same file -> NOT suppressed; HardBlocker -> NOT suppressed!
	curSrc := map[string][]byte{
		"a.go": []byte("package a\n// added comment\n// another comment\nfunc Foo() {\n\tif err != nil {}\n\tif err2 != nil { return nil }\n}\n"),
	}
	curFindings := []model.Finding{
		{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevBlocker, File: "a.go", Line: 5, Message: "Empty error handler in Foo"},
		{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevBlocker, File: "a.go", Line: 6, Message: "Empty error handler in Bar"},
		{RuleID: "RAW_SECRET_IN_CODE", Severity: model.SevBlocker, HardBlocker: true, File: "a.go", Line: 4, Message: "AWS key leaked"},
	}
	applied, suppressed := ApplyBaseline(curFindings, curSrc, bl)
	if suppressed != 1 {
		t.Fatalf("expected exactly 1 baselined finding suppressed, got %d (%+v)", suppressed, applied)
	}
	if applied[0].OverriddenBy != "baseline" {
		t.Fatalf("expected shifted identical finding to be baselined, got %+v", applied[0])
	}
	if applied[1].OverriddenBy != "" {
		t.Fatalf("swap-attack: new finding in same file was falsely suppressed by baseline: %+v", applied[1])
	}
	if applied[2].OverriddenBy != "" {
		t.Fatalf("HardBlocker was falsely suppressed by baseline: %+v", applied[2])
	}
}

func TestWave12RiskTierAndStageEnforcement(t *testing.T) {
	// Docs-only change stays low risk even with large line count; auth change escalates to high/critical!
	lowRisk := graph.AssessDiffRisk(graph.RiskInput{
		ChangedFiles:  []string{"README.md"},
		NumStatByFile: map[string]int{"README.md": 500},
	})
	if lowRisk.Tier != "low" || lowRisk.Score > 15 {
		t.Fatalf("expected docs-only diff to clamp to low risk (<=15), got %+v", lowRisk)
	}

	findings := []model.Finding{
		{RuleID: "DOC_SYMBOL_OR_PATH_DRIFT", Severity: model.SevBlocker, File: "README.md", Line: 5, Message: "stale ref"},
		{RuleID: "TEST_SKIP_ADDED", Severity: model.SevBlocker, NoInlineWaiver: true, File: "app_test.go", Line: 10, Message: "skip"},
		{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevAdvisory, File: "auth/jwt.go", Line: 20, Message: "empty catch"},
	}
	// StagePR + low risk: workflow hygiene (DOC_SYMBOL_OR_PATH_DRIFT) downgrades to Advisory, Core Integrity (TEST_SKIP_ADDED) STAYS Blocker!
	lowOut := applyStageAndRiskPolicy(findings, StagePR, "auto", ProfileProduct, lowRisk)
	if lowOut[0].Severity != model.SevAdvisory {
		t.Fatalf("expected DOC_SYMBOL_OR_PATH_DRIFT downgraded on low-risk PR, got %+v", lowOut[0])
	}
	if lowOut[1].Severity != model.SevBlocker {
		t.Fatalf("Core Integrity TEST_SKIP_ADDED MUST NEVER be downgraded on low-risk PR, got %+v", lowOut[1])
	}

	// StagePR + high risk in mode=auto MUST NOT surprise-promote advisories to Blocker;
	// non-AdvisoryOnly advisories promote only on StageMergeQueue/StageRelease or explicit mode=strict!
	highRisk := model.RiskSummary{Score: 70, Tier: "high"}
	highOut := applyStageAndRiskPolicy(findings, StagePR, "auto", ProfileProduct, highRisk)
	if highOut[2].Severity != model.SevAdvisory {
		t.Fatalf("expected StagePR auto mode NOT to surprise-promote advisory to Blocker, got %+v", highOut[2])
	}
	mqOut := applyStageAndRiskPolicy(findings, StageMergeQueue, "auto", ProfileProduct, highRisk)
	if mqOut[2].Severity != model.SevBlocker {
		t.Fatalf("expected non-AdvisoryOnly advisory promoted to Blocker on StageMergeQueue, got %+v", mqOut[2])
	}
}

func TestWave12MonorepoNearestAncestorEnvAndOpenAPI(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=d@e.c", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=d@e.c")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	_ = os.MkdirAll(filepath.Join(dir, "services", "billing", "src"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".env.example"), []byte("ROOT_ONLY_KEY=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "services", "billing", ".env.example"), []byte("BILLING_API_KEY=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "services", "billing", "openapi.yaml"), []byte("paths:\n  /v1/invoices:\n    get:\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "services", "billing", "src", "app.ts"), []byte("export const ok = true;\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	pairs := []FilePair{
		{
			Path: "services/billing/src/app.ts",
			Base: &astcore.FileFacts{Path: "services/billing/src/app.ts"},
			Head: &astcore.FileFacts{
				Path:    "services/billing/src/app.ts",
				EnvKeys: []string{"BILLING_API_KEY", "UNDOC_BILLING_VAR"},
				Routes: []astcore.RouteDecl{
					{Method: "GET", Path: "/v1/invoices", Line: 5},
					{Method: "POST", Path: "/v1/refunds", Line: 8},
				},
			},
		},
	}
	fs := CheckEnvAndOpenAPIDrift(ctx, repo, "", pairs, nil)
	var gotEnv, gotOAS bool
	for _, f := range fs {
		if f.RuleID == "ENV_VAR_UNDOCUMENTED" {
			if strings.Contains(f.Message, "BILLING_API_KEY") {
				t.Fatalf("BILLING_API_KEY is documented in services/billing/.env.example! false positive: %+v", f)
			}
			if strings.Contains(f.Message, "UNDOC_BILLING_VAR") && strings.Contains(f.Message, "services/billing/.env.example") {
				gotEnv = true
			}
		}
		if f.RuleID == "OPENAPI_ROUTE_DRIFT" {
			if strings.Contains(f.Message, "/v1/invoices") {
				t.Fatalf("/v1/invoices is in services/billing/openapi.yaml! false positive: %+v", f)
			}
			if strings.Contains(f.Message, "/v1/refunds") && strings.Contains(f.Message, "services/billing/openapi.yaml") {
				gotOAS = true
			}
		}
	}
	if !gotEnv || !gotOAS {
		t.Fatalf("expected monorepo nearest-ancestor env & openapi findings, got %+v", fs)
	}
}

func TestWave12RuleTamperingDay0InitAndProductionHelperBlindspot(t *testing.T) {
	// 1. Prod file named `src/utils/helpers.ts` MUST NOT be misclassified as a test helper!
	if astcore.IsTestHelperFile("src/utils/helpers.ts") {
		t.Fatalf("security blindspot: prod file src/utils/helpers.ts must NOT be classified as test helper")
	}
	if !astcore.IsTestHelperFile("src/test/helpers.ts") {
		t.Fatalf("expected src/test/helpers.ts to be classified as test helper")
	}

	// 2. Day-0 loup init (adding new loup.toml + setup files with safe defaults) MUST NOT self-block!
	changesInit := []string{"loup.toml", "AGENTS.md", ".claude/settings.json", ".gitattributes", ".github/workflows/loup-check.yml"}
	safeToml := []byte("[verify]\nmode = \"auto\"\n")
	if fs := CheckRuleTamperingWithTOML(changesInit, nil, safeToml); len(fs) != 0 {
		t.Fatalf("Day-0 loup init with safe loup.toml must not self-block, got %+v", fs)
	}

	// 3. Adding a new loup.toml that weakens rules MUST STILL BLOCK (even in a setup-only commit)!
	weakToml := []byte("[verify]\ndisabled_rules = [\"TEST_SKIP_ADDED\"]\n")
	if fs := CheckRuleTamperingWithTOML(changesInit, nil, weakToml); len(fs) == 0 {
		t.Fatalf("adding weakening loup.toml MUST block!")
	}
	//    And touching loup.toml alongside prod code MUST STILL BLOCK!
	if fs := CheckRuleTamperingWithTOML([]string{"loup.toml", "main.go"}, nil, safeToml); len(fs) == 0 {
		t.Fatalf("modifying loup.toml alongside prod code MUST block!")
	}

	// 4. Modifying .loup/baseline.json alongside code MUST BLOCK!
	changesBL := []string{".loup/baseline.json", "main.go"}
	if fs := CheckRuleTamperingWithTOML(changesBL, nil, nil); len(fs) == 0 {
		t.Fatalf("modifying .loup/baseline.json alongside code MUST block!")
	}

	// 5. Wave 12 Red-Team P0-4 regressions: weakening newly added loup.toml via include_paths, mode="fast",
	//    profile="prototype", or auto_wrap_allow=true MUST block, AND custom baseline_path MUST be protected!
	for _, bad := range []string{
		"[git]\ninclude_paths = [\"none/**\"]\n",
		"[verify]\nmode = \"fast\"\n",
		"[verify]\nprofile = \"prototype\"\n",
		"[hooks]\nauto_wrap = true\nauto_wrap_allow = true\n",
	} {
		if fs := CheckRuleTamperingWithTOML(changesInit, nil, []byte(bad)); len(fs) == 0 {
			t.Fatalf("weakening new loup.toml (%q) MUST block!", bad)
		}
	}
	if fs := CheckRuleTamperingWithTOML([]string{"ops/custom-baseline.json", "main.go"}, nil, nil, "ops/custom-baseline.json"); len(fs) == 0 {
		t.Fatalf("modifying custom verify.baseline_path alongside code MUST block!")
	}
}

func TestWave12RedTeamRegressionsP0P1(t *testing.T) {
	// P0-1: FindingFingerprint embeds `<RULE_ID>:<rel_path>:<hex16>` for `baseline tighten`
	fp := FindingFingerprint(model.Finding{RuleID: "KB_BROKEN_PATH_LINK", File: "docs/kb/a.md", Message: "missing"}, "ref")
	if !strings.HasPrefix(fp, "KB_BROKEN_PATH_LINK:docs/kb/a.md:") {
		t.Fatalf("unexpected fingerprint format: %q", fp)
	}

	// P0-2: ApplyBaselineWithLoader resolves untouched file lines lazily!
	untouchedSrc := "package kb\n// broken ref line\n"
	fKB := model.Finding{RuleID: "KB_BROKEN_PATH_LINK", Severity: model.SevBlocker, File: "docs/kb/old.md", Line: 2, Message: "missing"}
	bl := BuildBaselineFromFindings([]model.Finding{fKB}, map[string][]byte{"docs/kb/old.md": []byte(untouchedSrc)})
	outBL, matched := ApplyBaselineWithLoader([]model.Finding{fKB}, map[string][]byte{}, bl, func(rel string) []byte {
		if rel == "docs/kb/old.md" {
			return []byte(untouchedSrc)
		}
		return nil
	})
	if matched != 1 || outBL[0].OverriddenBy != "baseline" {
		t.Fatalf("P0-2: untouched-file baseline finding failed to match via lazy loader: matched=%d out=%+v", matched, outBL)
	}

	// P0-5: Replacing 1 of 2 jwt.verify calls with jwt.decode MUST still block AUTH_OR_TLS_DOWNGRADED!
	baseJWT := &astcore.FileFacts{Path: "auth.ts", JWTVerifyCount: 2}
	headJWT := &astcore.FileFacts{
		Path:           "auth.ts",
		JWTVerifyCount: 1,
		Signals: []astcore.SecuritySignal{
			{Kind: "auth_tls_downgrade", Line: 12, Target: "jwt.decode", Detail: "Unverified JWT decode", Severity: "advisory"},
		},
	}
	jwtFindings := diffSecuritySignalsMultiset("auth.ts", baseJWT, headJWT, "auth_tls_downgrade", "AUTH_OR_TLS_DOWNGRADED", "agent-sec")
	if len(jwtFindings) != 1 || jwtFindings[0].Severity != model.SevBlocker || !jwtFindings[0].NoInlineWaiver {
		t.Fatalf("P0-5: partial jwt.verify -> jwt.decode downgrade must be Tier-B Blocker, got %+v", jwtFindings)
	}

	// P0-6: `--mode fast` MUST NOT be clobbered back to strict when loup.toml has verify.blockers = "strict"!
	strictCfg := config.Default()
	strictCfg.Verify.Blockers = "strict"
	adv := []model.Finding{{RuleID: "SILENT_ERROR_FALLBACK", Severity: model.SevAdvisory, File: "a.go", Line: 5, Message: "silent"}}
	fastOut := FinalizeFindings(adv, nil, Options{Config: strictCfg, Mode: "fast", Stage: string(StagePR)})
	if len(fastOut) != 1 || fastOut[0].Severity != model.SevAdvisory {
		t.Fatalf("P0-6: --mode fast was clobbered by strict config: %+v", fastOut)
	}

	// P1-5: GOPRIVATE=github.com/myorg/* must match github.com/myorg/pkg (no double-slash bug!)
	t.Setenv("GOPRIVATE", "github.com/myorg/*")
	if !isGoPrivateMod("github.com/myorg/pkg") {
		t.Fatalf("P1-5: GOPRIVATE wildcard github.com/myorg/* failed to match github.com/myorg/pkg")
	}

	// P1-6: Migration file containing "reset" in filename MUST stay Blocker on DROP TABLE!
	sqlDrop := CheckSQLMigrationSafety("db/migrations/20260401_drop_password_reset_tokens.sql", nil, []byte("DROP TABLE password_reset_tokens;\n"), "postgres", false)
	if len(sqlDrop) == 0 || sqlDrop[0].Severity != model.SevBlocker {
		t.Fatalf("P1-6: real migration with 'reset' in name was wrongly downgraded: %+v", sqlDrop)
	}

	// P1-7: NEXT_PUBLIC_SENTRY_AUTH_TOKEN is a secret (not public Sentry DSN)!
	if !isSensitiveClientEnvVar("NEXT_PUBLIC_SENTRY_AUTH_TOKEN") {
		t.Fatalf("P1-7: NEXT_PUBLIC_SENTRY_AUTH_TOKEN must be flagged as sensitive")
	}
	if isSensitiveClientEnvVar("NEXT_PUBLIC_SENTRY_DSN") {
		t.Fatalf("P1-7: NEXT_PUBLIC_SENTRY_DSN must remain allowlisted as public")
	}
}

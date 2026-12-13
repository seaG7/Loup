package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

const AstGrepDir = ".loup/sg-rules"

// HasAstGrepRules reports whether <repoRoot>/.loup/sg-rules contains at least one *.yml/*.yaml rule.
func HasAstGrepRules(repoRoot string) bool {
	dir := filepath.Join(repoRoot, filepath.FromSlash(AstGrepDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		l := strings.ToLower(e.Name())
		if strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml") {
			return true
		}
	}
	return false
}

// RunAstGrepTrusted executes `ast-grep scan --json=compact` (NEVER `sg`!) using trusted BaseRef
// rule buffers (`baseRules`) and optional HeadRef file snapshots (`headFiles`, nil -> working tree).
// Always passes `--` before filenames to prevent flag injection and fails closed in `--ci` if binary missing!
func RunAstGrepTrusted(ctx context.Context, repoRoot string, baseRules map[string][]byte, headFiles map[string][]byte, changedPaths []string, ciMode bool) ([]model.Finding, error) {
	if len(baseRules) == 0 {
		return nil, nil
	}
	bin, err := exec.LookPath("ast-grep")
	if err != nil {
		if ciMode {
			return []model.Finding{{
				RuleID:      "AST_GREP_MISSING",
				Category:    "custom-rule",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        AstGrepDir,
				Line:        1,
				Message:     ".loup/sg-rules/ contains active ast-grep rules, but `ast-grep` binary is not installed in CI",
				FixHint:     "Install `ast-grep` in your CI runner (e.g. `cargo install ast-grep` or official release binary).",
			}}, nil
		}
		return []model.Finding{{
			RuleID:   "AST_GREP_MISSING",
			Category: "custom-rule",
			Severity: model.SevAdvisory,
			File:     AstGrepDir,
			Line:     1,
			Message:  ".loup/sg-rules/ has rules, but `ast-grep` is not in PATH (skipped locally; blocks in --ci)",
			FixHint:  "Install `ast-grep` locally so structural rules run before push.",
		}}, nil
	}

	tmpDir, err := os.MkdirTemp("", "loup-astgrep-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	// Materialize trusted BaseRef rules into temp dir.
	ruleNames := make([]string, 0, len(baseRules))
	for k := range baseRules {
		ruleNames = append(ruleNames, k)
	}
	slices.Sort(ruleNames)

	var rulePaths []string
	for i, name := range ruleNames {
		rf := filepath.Join(tmpDir, fmt.Sprintf("rule_%03d_%s", i, filepath.Base(name)))
		if err := os.WriteFile(rf, baseRules[name], 0o600); err != nil {
			return nil, err
		}
		rulePaths = append(rulePaths, rf)
	}

	// Choose scan root: materialized HeadRef snapshots if provided, otherwise working tree.
	scanDir := repoRoot
	var targetPaths []string
	if headFiles != nil {
		scanDir = filepath.Join(tmpDir, "files")
		for _, rel := range changedPaths {
			raw, ok := headFiles[rel]
			if !ok || len(raw) == 0 {
				continue
			}
			dst := filepath.Join(scanDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(dst, raw, 0o600); err != nil {
				return nil, err
			}
			targetPaths = append(targetPaths, rel)
		}
	} else {
		for _, rel := range changedPaths {
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if info, statErr := os.Stat(full); statErr == nil && !info.IsDir() {
				targetPaths = append(targetPaths, rel)
			}
		}
	}
	if len(targetPaths) == 0 {
		return nil, nil
	}

	var all []model.Finding
	for _, rf := range rulePaths {
		args := []string{"scan", "--rule", rf, "--json=compact", "--"}
		args = append(args, targetPaths...)
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = scanDir
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if stdout.Len() == 0 {
			if runErr != nil {
				return nil, fmt.Errorf("ast-grep scan %s: %w (%s)", filepath.Base(rf), runErr, strings.TrimSpace(stderr.String()))
			}
			continue
		}
		parsed, pErr := parseAstGrepCompactJSON(stdout.Bytes())
		if pErr != nil {
			return nil, fmt.Errorf("parse ast-grep output for %s: %w", filepath.Base(rf), pErr)
		}
		all = append(all, parsed...)
	}
	return all, nil
}

// RunAstGrepTests runs `ast-grep test` when `.loup/sg-rules/` exists and `ast-grep` is available,
// using repo's sgconfig.yml if present or synthesizing a temporary config pointing to `.loup/sg-rules`.
func RunAstGrepTests(ctx context.Context, repoRoot string) error {
	if !HasAstGrepRules(repoRoot) {
		return nil
	}
	bin, err := exec.LookPath("ast-grep")
	if err != nil {
		return fmt.Errorf(".loup/sg-rules/ has rules, but `ast-grep` binary is not in PATH")
	}
	args := []string{"test"}
	if _, statErr := os.Stat(filepath.Join(repoRoot, "sgconfig.yml")); statErr != nil {
		// Only run if test fixtures exist under .loup/sg-tests or sgconfig.yml is configured.
		testDir := filepath.Join(repoRoot, ".loup", "sg-tests")
		if _, tErr := os.Stat(testDir); tErr != nil {
			return nil
		}
		tmpCfg, cErr := os.CreateTemp("", "loup-sgconfig-*.yml")
		if cErr != nil {
			return cErr
		}
		cfgPath := tmpCfg.Name()
		_, _ = fmt.Fprintf(tmpCfg, "ruleDirs:\n  - %s\ntestConfigs:\n  - testDir: %s\n",
			filepath.ToSlash(filepath.Join(repoRoot, ".loup", "sg-rules")),
			filepath.ToSlash(testDir))
		_ = tmpCfg.Close()
		defer os.Remove(cfgPath)
		args = append(args, "--config", cfgPath)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = repoRoot
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ast-grep test failed: %w\n%s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

func parseAstGrepCompactJSON(raw []byte) ([]model.Finding, error) {
	var items []struct {
		RuleID   string `json:"ruleId"`
		Message  string `json:"message"`
		Severity string `json:"severity"`
		File     string `json:"file"`
		Range    struct {
			Start struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"range"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	out := make([]model.Finding, 0, len(items))
	for _, it := range items {
		sev := model.SevAdvisory
		hard := false
		if strings.EqualFold(it.Severity, "error") {
			sev = model.SevBlocker
			hard = true
		}
		out = append(out, model.Finding{
			RuleID:      "ASTGREP:" + it.RuleID,
			Category:    "custom-rule",
			Severity:    sev,
			HardBlocker: hard,
			File:        filepath.ToSlash(it.File),
			Line:        it.Range.Start.Line + 1,
			Message:     it.Message,
		})
	}
	return out, nil
}

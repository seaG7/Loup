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

	"go.yaml.in/yaml/v3"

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

// tryConvertSGYAMLToNative attempts to compile an ast-grep YAML rule into Loup's native pure-Go gotreesitter engine.
// Returns (spec, true) ONLY when every rule predicate is natively supported and compiles error-free (fail-closed!).
func tryConvertSGYAMLToNative(raw []byte) (model.RuleSpec, bool) {
	var doc struct {
		ID       string         `yaml:"id"`
		Language string         `yaml:"language"`
		Severity string         `yaml:"severity"`
		Message  string         `yaml:"message"`
		Fix      string         `yaml:"fix"`
		Rule     map[string]any `yaml:"rule"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil || doc.ID == "" || doc.Language == "" || len(doc.Rule) == 0 {
		return model.RuleSpec{}, false
	}
	sev := model.SevAdvisory
	if strings.EqualFold(doc.Severity, "error") || strings.EqualFold(doc.Severity, "blocker") {
		sev = model.SevBlocker
	}
	spec := model.RuleSpec{
		ID:       doc.ID,
		Kind:     model.RuleASTPattern,
		Lang:     doc.Language,
		Severity: sev,
		Message:  doc.Message,
		Fix:      doc.Fix,
	}
	extractPat := func(v any) (string, bool) {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return s, true
		}
		if m, ok := v.(map[string]any); ok {
			if len(m) == 1 {
				if p, ok := m["pattern"].(string); ok && strings.TrimSpace(p) != "" {
					return p, true
				}
			} else if len(m) == 2 {
				if sb, ok := m["stopBy"].(string); ok && sb == "end" {
					if p, ok := m["pattern"].(string); ok && strings.TrimSpace(p) != "" {
						return p, true
					}
				}
			}
		}
		return "", false
	}
	for k, v := range doc.Rule {
		switch k {
		case "pattern":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Pattern = p
		case "not":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Not = p
		case "inside":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Inside = p
		case "has":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Has = p
		case "follows":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Follows = p
		case "precedes":
			p, ok := extractPat(v)
			if !ok {
				return model.RuleSpec{}, false
			}
			spec.Precedes = p
		case "all", "any":
			arr, ok := v.([]any)
			if !ok || len(arr) == 0 {
				return model.RuleSpec{}, false
			}
			var pats []string
			for _, item := range arr {
				p, ok := extractPat(item)
				if !ok {
					return model.RuleSpec{}, false
				}
				pats = append(pats, p)
			}
			if k == "all" {
				spec.All = pats
			} else {
				spec.Any = pats
			}
		default:
			// Unsupported ast-grep feature (kind/regex/constraints/nthChild/etc.) -> route to batched ast-grep fallback
			return model.RuleSpec{}, false
		}
	}
	if err := Validate(spec); err != nil {
		return model.RuleSpec{}, false
	}
	return spec, true
}

// RunAstGrepTrusted runs `.loup/sg-rules/*.yml` using trusted BaseRef rule buffers (`baseRules`):
// 1. Executes every natively-supported rule directly via Loup's pure-Go gotreesitter engine (0 external binaries!).
// 2. Routes any remaining advanced YAML rules to a SINGLE batched `ast-grep scan --config <tmp> --json=compact` invocation.
func RunAstGrepTrusted(ctx context.Context, repoRoot string, baseRules map[string][]byte, headFiles map[string][]byte, changedPaths []string, ciMode bool) ([]model.Finding, error) {
	if len(baseRules) == 0 {
		return nil, nil
	}

	ruleNames := make([]string, 0, len(baseRules))
	for k := range baseRules {
		ruleNames = append(ruleNames, k)
	}
	slices.Sort(ruleNames)

	var nativeSpecs []model.RuleSpec
	fallbackRules := make(map[string][]byte)
	for _, name := range ruleNames {
		if spec, ok := tryConvertSGYAMLToNative(baseRules[name]); ok {
			nativeSpecs = append(nativeSpecs, spec)
		} else {
			fallbackRules[name] = baseRules[name]
		}
	}

	var all []model.Finding
	if len(nativeSpecs) > 0 && len(changedPaths) > 0 {
		rawByPath := headFiles
		if rawByPath == nil {
			rawByPath = make(map[string][]byte, len(changedPaths))
			if root, err := os.OpenRoot(repoRoot); err == nil {
				defer root.Close()
				for _, rel := range changedPaths {
					if data, rErr := root.ReadFile(filepath.ToSlash(rel)); rErr == nil {
						rawByPath[filepath.ToSlash(rel)] = data
					}
				}
			}
		}
		nativeFindings := EvaluateStructuralRules(nativeSpecs, EvalContext{
			ChangedFiles: changedPaths,
			RawByPath:    rawByPath,
		})
		for i := range nativeFindings {
			// Unify RuleID prefix (`ASTGREP:<id>`) & NoInlineWaiver across native and fallback sg-rules!
			nativeFindings[i].RuleID = "ASTGREP:" + strings.TrimPrefix(nativeFindings[i].RuleID, "CUSTOM:")
			if nativeFindings[i].Fix != nil {
				nativeFindings[i].Fix.RuleID = nativeFindings[i].RuleID
			}
		}
		all = append(all, nativeFindings...)
	}

	if len(fallbackRules) == 0 {
		return all, nil
	}

	bin, err := exec.LookPath("ast-grep")
	if err != nil {
		if ciMode {
			return append(all, model.Finding{
				RuleID:      "AST_GREP_MISSING",
				Category:    "custom-rule",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        AstGrepDir,
				Line:        1,
				Message:     ".loup/sg-rules/ contains advanced ast-grep rules, but `ast-grep` binary is not installed in CI",
				FixHint:     "Install `ast-grep` in your CI runner or express the rule with native `ast_pattern` syntax.",
			}), nil
		}
		return append(all, model.Finding{
			RuleID:   "AST_GREP_MISSING",
			Category: "custom-rule",
			Severity: model.SevAdvisory,
			File:     AstGrepDir,
			Line:     1,
			Message:  ".loup/sg-rules/ has advanced rules, but `ast-grep` is not in PATH (skipped locally; blocks in --ci)",
			FixHint:  "Install `ast-grep` locally so advanced structural rules run before push.",
		}), nil
	}

	tmpDir, err := os.MkdirTemp("", "loup-astgrep-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	// Materialize all remaining BaseRef rules into ONE rules dir + ONE sgconfig.yml for a single batched invocation!
	rulesSubDir := filepath.Join(tmpDir, "rules")
	if err := os.MkdirAll(rulesSubDir, 0o700); err != nil {
		return nil, err
	}
	fbNames := make([]string, 0, len(fallbackRules))
	for k := range fallbackRules {
		fbNames = append(fbNames, k)
	}
	slices.Sort(fbNames)
	for i, name := range fbNames {
		rf := filepath.Join(rulesSubDir, fmt.Sprintf("rule_%03d_%s", i, filepath.Base(name)))
		if err := os.WriteFile(rf, fallbackRules[name], 0o600); err != nil {
			return nil, err
		}
	}
	cfgPath := filepath.Join(tmpDir, "sgconfig.yml")
	if err := os.WriteFile(cfgPath, []byte("ruleDirs:\n  - "+filepath.ToSlash(rulesSubDir)+"\n"), 0o600); err != nil {
		return nil, err
	}

	// Choose scan root: materialized HeadRef snapshots if provided, otherwise working tree.
	scanDir := repoRoot
	var targetPaths []string
	if headFiles != nil {
		scanDir = filepath.Join(tmpDir, "files")
		for _, rel := range changedPaths {
			relSlash := filepath.ToSlash(rel)
			if !filepath.IsLocal(filepath.FromSlash(relSlash)) {
				continue
			}
			raw, ok := headFiles[rel]
			if !ok || len(raw) == 0 {
				continue
			}
			dst := filepath.Join(scanDir, filepath.FromSlash(relSlash))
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
		return all, nil
	}

	args := []string{"scan", "--config", cfgPath, "--json=compact", "--"}
	args = append(args, targetPaths...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = scanDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if stdout.Len() == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("ast-grep scan: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
		}
		return all, nil
	}
	parsed, pErr := parseAstGrepCompactJSON(stdout.Bytes())
	if pErr != nil {
		return nil, fmt.Errorf("parse ast-grep output: %w", pErr)
	}
	all = append(all, parsed...)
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
			End struct {
				Line int `json:"line"`
			} `json:"end"`
		} `json:"range"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	out := make([]model.Finding, 0, len(items))
	for _, it := range items {
		sev := model.SevAdvisory
		if strings.EqualFold(it.Severity, "error") {
			sev = model.SevBlocker
		}
		startLine := it.Range.Start.Line + 1
		endLine := it.Range.End.Line + 1
		if endLine < startLine {
			endLine = startLine
		}
		out = append(out, model.Finding{
			RuleID:         "ASTGREP:" + it.RuleID,
			Category:       "custom-rule",
			Severity:       sev,
			NoInlineWaiver: sev == model.SevBlocker,
			File:           strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(it.File), `\`, "/"), "./"),
			Line:           startLine,
			EndLine:        endLine,
			Message:        it.Message,
		})
	}
	return out, nil
}

// FilterFindingsByLines scopes ast-grep findings strictly to diff-added/modified lines
// (including any multi-line match spanning `[f.Line .. f.EndLine]`) so adopting `.loup/sg-rules/`
// on a legacy repository produces zero pre-existing legacy noise.
func FilterFindingsByLines(findings []model.Finding, addedLinesByFile map[string]map[int]bool) []model.Finding {
	if len(findings) == 0 || len(addedLinesByFile) == 0 {
		return findings
	}
	normMap := make(map[string]map[int]bool, len(addedLinesByFile))
	for k, v := range addedLinesByFile {
		normMap[strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(k), `\`, "/"), "./")] = v
	}
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "AST_GREP_MISSING" {
			out = append(out, f)
			continue
		}
		norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(f.File), `\`, "/"), "./")
		added, ok := normMap[norm]
		if !ok {
			out = append(out, f)
			continue
		}
		if len(added) == 0 {
			continue // Deletion-only or formatting-unchanged diff: no newly introduced violations.
		}
		endLine := max(f.Line, f.EndLine)
		matched := false
		for ln := f.Line; ln <= endLine; ln++ {
			if added[ln] {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, f)
		}
	}
	return out
}

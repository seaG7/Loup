package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

const maxIngestBytes int64 = 32 * 1024 * 1024

var knownIngestFormats = map[string]bool{
	"auto":       true,
	"sarif":      true,
	"gitleaks":   true,
	"trufflehog": true,
	"squawk":     true,
	"oasdiff":    true,
	"biome":      true,
	"ast-grep":   true,
	"trivy":      true,
}

// allowedAdapterBins enforces a strict bare-binary allowlist (zero interpreters, zero repo-local execution).
var allowedAdapterBins = map[string]bool{
	"squawk":        true,
	"oasdiff":       true,
	"gitleaks":      true,
	"trufflehog":    true,
	"biome":         true,
	"ruff":          true,
	"golangci-lint": true,
	"opengrep":      true,
	"semgrep":       true,
	"trivy":         true,
	"oxlint":        true,
	"ast-grep":      true,
	"zizmor":        true,
	"osv-scanner":   true,
	"go":            true,
	"tsc":           true,
	"pyright":       true,
	"cargo":         true,
}

var bannedAdapterFlags = map[string]bool{
	"-c":             true,
	"-e":             true,
	"--exec":         true,
	"-exec":          true,
	"-vettool":       true,
	"-toolexec":      true,
	"--fix":          true,
	"--write":        true,
	"-w":             true,
	"--unsafe":       true,
	"--unsafe-fixes": true,
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	if t := strings.TrimSpace(v); t != "" {
		*s = append(*s, t)
	}
	return nil
}

// parseIngestArg splits `--ingest <format>:<path>` ONLY when the prefix before `:` is a known format keyword,
// so Windows paths like `C:\reports\out.sarif` are never misparsed as format="C"!
func parseIngestArg(raw string) (format, path string) {
	raw = strings.TrimSpace(raw)
	if left, right, ok := strings.Cut(raw, ":"); ok {
		kw := strings.ToLower(strings.TrimSpace(left))
		if knownIngestFormats[kw] && strings.TrimSpace(right) != "" {
			return kw, strings.TrimSpace(right)
		}
	}
	return "auto", raw
}

// loadIngestedFindings reads and parses all `--ingest` files (capped at 32 MiB each) into normalized external Findings.
func loadIngestedFindings(specs []string, repoRoot string) ([]model.Finding, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	var all []model.Finding
	for _, spec := range specs {
		format, filePath := parseIngestArg(spec)
		if filePath == "" {
			continue
		}
		f, err := os.Open(filePath)
		if err != nil {
			return nil, fmt.Errorf("ingest %s: %w", filePath, err)
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, maxIngestBytes+1))
		_ = f.Close()
		if rErr != nil {
			return nil, fmt.Errorf("ingest read %s: %w", filePath, rErr)
		}
		if int64(len(raw)) > maxIngestBytes {
			return nil, fmt.Errorf("ingest %s exceeds 32 MiB safety limit", filePath)
		}
		findings, pErr := digest.DetectAndParseExternal(format, raw, repoRoot)
		if pErr != nil {
			return nil, fmt.Errorf("ingest parse %s (%s): %w", filePath, format, pErr)
		}
		all = append(all, findings...)
	}
	return all, nil
}

// validateAdapterSpec enforces Spec 10 C1 security guardrails:
// bare allowlisted binary name, no path separators, no interpreters, no mutating/exec flags,
// and resolved PATH executable MUST NOT reside inside repoTop (blocks poisoned node_modules/.bin!).
func validateAdapterSpec(spec config.AdapterSpec, repoTop string) (string, error) {
	if len(spec.Command) == 0 || strings.TrimSpace(spec.Command[0]) == "" {
		return "", fmt.Errorf("adapter %q has empty command", spec.Name)
	}
	bin := strings.TrimSpace(spec.Command[0])
	if strings.ContainsAny(bin, `/\`) {
		return "", fmt.Errorf("adapter %q rejected: command %q must be a bare binary name (no path separators)", spec.Name, bin)
	}
	lowBin := strings.ToLower(strings.TrimSuffix(bin, ".exe"))
	if !allowedAdapterBins[lowBin] {
		return "", fmt.Errorf("adapter %q rejected: binary %q is not in Loup's strict read-only adapter allowlist", spec.Name, bin)
	}
	// Strict subcommand allowlist for compiler/build-tool binaries (closes untrusted PR RCE via
	// `go run`, `go generate`, `go vet -vettool=...`, `cargo clippy` [runs build.rs/proc-macros!], `cargo run`).
	switch lowBin {
	case "go":
		if len(spec.Command) < 2 || strings.ToLower(strings.TrimSpace(spec.Command[1])) != "vet" {
			return "", fmt.Errorf("adapter %q rejected: `go` adapter only permits `go vet` (forbids run/generate/test/tool)", spec.Name)
		}
	case "cargo":
		sub := ""
		if len(spec.Command) >= 2 {
			sub = strings.ToLower(strings.TrimSpace(spec.Command[1]))
		}
		if sub != "audit" && sub != "deny" {
			return "", fmt.Errorf("adapter %q rejected: `cargo` adapter only permits zero-compile `cargo audit` or `cargo deny` (run clippy in a separate CI step via --ingest sarif:...)", spec.Name)
		}
	}
	for _, arg := range spec.Command[1:] {
		al := strings.ToLower(strings.TrimSpace(arg))
		if bannedAdapterFlags[al] ||
			strings.HasPrefix(al, "--fix=") ||
			strings.HasPrefix(al, "--exec=") ||
			strings.HasPrefix(al, "-exec=") ||
			strings.HasPrefix(al, "-vettool=") ||
			strings.HasPrefix(al, "--vettool=") ||
			strings.HasPrefix(al, "-toolexec=") ||
			strings.HasPrefix(al, "--toolexec=") {
			return "", fmt.Errorf("adapter %q rejected: disallowed mutating/exec flag %q", spec.Name, arg)
		}
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return "", err
	}
	absBin, err := filepath.Abs(resolved)
	if err == nil {
		if eval, eErr := filepath.EvalSymlinks(absBin); eErr == nil {
			absBin = eval
		}
	}
	if repoTop != "" {
		absRepo, _ := filepath.Abs(repoTop)
		if evalRepo, eErr := filepath.EvalSymlinks(absRepo); eErr == nil {
			absRepo = evalRepo
		}
		if rel, rErr := filepath.Rel(absRepo, absBin); rErr == nil && rel != "" && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			return "", fmt.Errorf("adapter %q rejected: binary %q resolves inside repository (%s)", spec.Name, bin, absBin)
		}
	}
	return absBin, nil
}

// runTrustedAdapters executes BaseRef-declared [[adapters]] ONLY when explicitly opted-in (`--adapters` or `LOUP_ALLOW_ADAPTERS=1`).
// Runs tamper pre-checks BEFORE spawning any external binary and applies crash-safe Supersedes!
func runTrustedAdapters(ctx context.Context, repo *gitrepo.Repo, trustedCfg config.Config, changes []gitrepo.FileChange, baseRef, headRef string, allowAdapters bool) ([]model.Finding, map[string][]string) {
	if !allowAdapters && os.Getenv("LOUP_ALLOW_ADAPTERS") != "1" {
		return nil, nil
	}
	if repo == nil || len(trustedCfg.Adapters) == 0 || len(changes) == 0 {
		return nil, nil
	}

	// SECURITY P0: Run rule & toolchain-config anti-tampering BEFORE spawning any external linter!
	if tamp := precheckTamperingBeforeAdapters(ctx, repo, trustedCfg, changes, baseRef, headRef); len(tamp) > 0 {
		return []model.Finding{{
			RuleID:      "ADAPTER_EXECUTION_FAILED",
			Category:    "agent-sec",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			External:    true,
			File:        tamp[0].File,
			Line:        tamp[0].Line,
			Message:     fmt.Sprintf("Refused to execute [[adapters]] because policy/toolchain config was tampered with (%s in %s)", tamp[0].RuleID, tamp[0].File),
		}}, nil
	}

	type adapterRunResult struct {
		name       string
		ran        bool
		findings   []model.Finding
		supersedes []string
		scope      []string
	}
	results := make([]adapterRunResult, len(trustedCfg.Adapters))
	workers := min(4, max(1, runtime.NumCPU()))
	if len(trustedCfg.Adapters) < workers {
		workers = len(trustedCfg.Adapters)
	}
	jobs := make(chan int, len(trustedCfg.Adapters))
	for i := range trustedCfg.Adapters {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				spec := trustedCfg.Adapters[idx]
				res := executeSingleTrustedAdapter(ctx, repo, spec, changes)
				results[idx] = res
			}
		}()
	}
	wg.Wait()

	var allFindings []model.Finding
	superseded := make(map[string][]string)
	for _, res := range results {
		allFindings = append(allFindings, res.findings...)
		for _, r := range res.supersedes {
			if t := strings.ToUpper(strings.TrimSpace(r)); t != "" {
				if existing, ok := superseded[t]; ok && len(existing) == 0 {
					continue // already repo-wide superseded
				}
				if len(res.scope) == 0 {
					superseded[t] = nil // repo-wide
				} else {
					superseded[t] = append(superseded[t], res.scope...)
				}
			}
		}
	}
	return allFindings, superseded
}

func executeSingleTrustedAdapter(ctx context.Context, repo *gitrepo.Repo, spec config.AdapterSpec, changes []gitrepo.FileChange) struct {
	name       string
	ran        bool
	findings   []model.Finding
	supersedes []string
	scope      []string
} {
	var out struct {
		name       string
		ran        bool
		findings   []model.Finding
		supersedes []string
		scope      []string
	}
	name := cmp.Or(strings.TrimSpace(spec.Name), "adapter")
	out.name = name
	out.scope = spec.Scope
	matchedFiles := filterAdapterChangedFiles(changes, spec.Scope)
	if len(spec.Scope) > 0 && len(matchedFiles) == 0 {
		return out
	}

	resolvedBin, vErr := validateAdapterSpec(spec, repo.TopLevel)
	if vErr != nil {
		if errors.Is(vErr, exec.ErrNotFound) {
			if spec.Optional {
				out.findings = append(out.findings, model.Finding{
					RuleID:       "ADAPTER_SKIPPED",
					Category:     "tool:" + name,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					External:     true,
					File:         "loup.toml",
					Line:         1,
					Message:      fmt.Sprintf("Optional adapter %q skipped (binary %q not found on PATH); built-in backstops remain active", name, spec.Command[0]),
				})
			} else {
				out.findings = append(out.findings, model.Finding{
					RuleID:   "ADAPTER_EXECUTION_FAILED",
					Category: "tool:" + name,
					Severity: model.SevBlocker,
					External: true,
					File:     "loup.toml",
					Line:     1,
					Message:  fmt.Sprintf("Required adapter %q binary %q not found on PATH", name, spec.Command[0]),
				})
			}
		} else {
			out.findings = append(out.findings, model.Finding{
				RuleID:      "ADAPTER_EXECUTION_FAILED",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				External:    true,
				File:        "loup.toml",
				Line:        1,
				Message:     vErr.Error(),
			})
		}
		return out
	}

	var tmpDir, tmpFile string
	useTmp := false
	rawArgs := make([]string, 0, len(spec.Command)+len(matchedFiles)+1)
	for _, a := range spec.Command[1:] {
		if strings.Contains(a, "{tmp}") {
			if !useTmp {
				d, mErr := os.MkdirTemp("", "loup-adapter-*")
				if mErr != nil {
					out.findings = append(out.findings, adapterFailFinding(name, spec.Optional, fmt.Sprintf("create temp dir: %v", mErr)))
					return out
				}
				tmpDir = d
				tmpFile = filepath.Join(d, "out.json")
				useTmp = true
				defer os.RemoveAll(tmpDir)
			}
			a = strings.ReplaceAll(a, "{tmp}", tmpFile)
		}
		rawArgs = append(rawArgs, a)
	}

	if strings.EqualFold(strings.TrimSpace(spec.FilesArg), "append") && len(matchedFiles) > 0 {
		rawArgs = append(rawArgs, "--")
		for _, f := range matchedFiles {
			if strings.HasPrefix(f, "-") {
				f = "./" + f
			}
			rawArgs = append(rawArgs, f)
		}
	}

	timeoutSec := cmp.Or(spec.TimeoutSec, 30)
	timeoutSec = min(max(timeoutSec, 1), 300)
	stdout, exitCode, runErr := runCommandWithTreeKill(ctx, time.Duration(timeoutSec)*time.Second, repo.TopLevel, resolvedBin, rawArgs, maxIngestBytes)
	if runErr != nil {
		out.findings = append(out.findings, adapterFailFinding(name, spec.Optional, fmt.Sprintf("adapter %q execution failed: %v", name, runErr)))
		return out
	}

	payload := stdout
	if useTmp {
		if raw, rErr := readCappedFile(tmpFile, maxIngestBytes); rErr == nil {
			payload = raw
		} else if exitCode != 0 {
			out.findings = append(out.findings, adapterFailFinding(name, spec.Optional, fmt.Sprintf("adapter %q exited %d without writing output: %v", name, exitCode, rErr)))
			return out
		} else {
			payload = nil
		}
	}
	parsed, pErr := digest.DetectAndParseExternal(cmp.Or(spec.Format, "auto"), payload, repo.TopLevel)
	if pErr != nil || (exitCode > 1 && len(parsed) == 0 && len(payload) > 0) {
		msg := fmt.Sprintf("adapter %q exited %d with unparseable output", name, exitCode)
		if pErr != nil {
			msg = fmt.Sprintf("adapter %q parse error (exit %d): %v", name, exitCode, pErr)
		}
		out.findings = append(out.findings, adapterFailFinding(name, spec.Optional, msg))
		return out
	}

	out.ran = true
	for i := range parsed {
		if spec.Domain != "" {
			parsed[i].DedupDomain = strings.ToLower(strings.TrimSpace(spec.Domain))
		}
		if spec.PromoteWarnings && parsed[i].Severity == model.SevAdvisory {
			parsed[i].AdvisoryOnly = false
		}
	}
	out.findings = append(out.findings, parsed...)
	out.supersedes = slices.Clone(spec.Supersedes)
	// When an external SAST adapter exits cleanly, automatically supersede opt-in built-in taint for its scope.
	isSAST := strings.EqualFold(strings.TrimSpace(spec.Domain), "sast")
	if !isSAST {
		lowName := strings.ToLower(strings.TrimSpace(spec.Name))
		for _, tok := range []string{"semgrep", "opengrep", "gosec", "codeql"} {
			if strings.Contains(lowName, tok) || (len(spec.Command) > 0 && strings.Contains(strings.ToLower(spec.Command[0]), tok)) {
				isSAST = true
				break
			}
		}
	}
	if isSAST {
		out.supersedes = append(out.supersedes, "TAINT_SQL_OR_CMD_INJECTION")
	}
	return out
}

func precheckTamperingBeforeAdapters(ctx context.Context, repo *gitrepo.Repo, trustedCfg config.Config, changes []gitrepo.FileChange, baseRef, headRef string) []model.Finding {
	rawPaths := make([]string, 0, len(changes)*2)
	var baseTOML, headTOML []byte
	baseRaw := make(map[string][]byte)
	headRaw := make(map[string][]byte)
	for _, ch := range changes {
		rawPaths = append(rawPaths, ch.Path)
		if ch.OldPath != "" {
			rawPaths = append(rawPaths, ch.OldPath)
		}
		if strings.EqualFold(filepath.ToSlash(ch.Path), config.DefaultFileName) || strings.EqualFold(filepath.ToSlash(ch.OldPath), config.DefaultFileName) {
			if baseRef != "" {
				baseTOML, _ = repo.ShowFile(ctx, baseRef, config.DefaultFileName)
			}
			if headRef == "" {
				headTOML, _ = repo.ReadWorkingFile(config.DefaultFileName)
			} else {
				headTOML, _ = repo.ShowFile(ctx, headRef, config.DefaultFileName)
			}
		}
		if verify.IsToolchainConfigFile(ch.Path, trustedCfg.Verify.ProtectedConfigs) {
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseRef != "" {
				if b, err := repo.ShowFile(ctx, baseRef, cmp.Or(ch.OldPath, ch.Path)); err == nil {
					baseRaw[filepath.ToSlash(ch.Path)] = b
				}
			}
			if ch.Kind != gitrepo.ChangeDeleted {
				var hb []byte
				if headRef == "" {
					hb, _ = repo.ReadWorkingFile(ch.Path)
				} else {
					hb, _ = repo.ShowFile(ctx, headRef, ch.Path)
				}
				if len(hb) > 0 {
					headRaw[filepath.ToSlash(ch.Path)] = hb
				}
			}
		}
	}
	tamp := verify.CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, trustedCfg.Verify.BaselinePath)
	tamp = append(tamp, verify.CheckToolchainConfigTampering(changes, baseRaw, headRaw, trustedCfg)...)
	return tamp
}

func filterAdapterChangedFiles(changes []gitrepo.FileChange, scope []string) []string {
	var out []string
	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		p := filepath.ToSlash(ch.Path)
		if len(scope) > 0 && !rules.MatchAnyGlob(scope, p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func adapterFailFinding(name string, optional bool, msg string) model.Finding {
	sev := model.SevBlocker
	if optional {
		sev = model.SevAdvisory
	}
	return model.Finding{
		RuleID:       "ADAPTER_EXECUTION_FAILED",
		Category:     "tool:" + name,
		Severity:     sev,
		AdvisoryOnly: optional,
		External:     true,
		File:         "loup.toml",
		Line:         1,
		Message:      msg,
	}
}

func readCappedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte cap", path, maxBytes)
	}
	return raw, nil
}

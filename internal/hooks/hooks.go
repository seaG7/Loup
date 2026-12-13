package hooks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

// ExitHookBlock is the standard Claude Code / Codex / Cursor / OpenCode exit code
// that feeds stderr directly back into the agent without spending system-prompt tokens.
const ExitHookBlock = 2

// Event represents a normalized agent hook payload parsed from stdin JSON across
// Claude Code, Codex CLI, Cursor, and OpenCode.
type Event struct {
	HookEventName  string         `json:"hook_event_name"`
	ToolName       string         `json:"tool_name"`
	ToolInput      map[string]any `json:"tool_input"`
	FilePath       string         `json:"file_path"`
	Command        string         `json:"command"`
	SessionID      string         `json:"session_id"`
	ConversationID string         `json:"conversation_id"`
	StopHookActive bool           `json:"stop_hook_active"`
	LoopCount      int            `json:"loop_count"` // Cursor stop hook loop counter!
	Agent          string         `json:"-"`          // Populated from CLI `--agent` flag
}

// Decision is the sub-20ms deterministic outcome of a hook invocation.
// Returns RuleIDs cleanly so Layer 8 cmd/loup can record telemetry without hooks importing analytics!
type Decision struct {
	Blocked    bool
	Message    string   // Emitted to stderr when Blocked == true
	StdoutJSON string   // Optional structured JSON for stdout on exit 0 (updatedInput / additionalContext)
	RuleIDs    []string // Triggered blocker rule IDs for telemetry
}

var (
	// Git global-flag tolerant prefix: matches `git`, `git -C repo`, `git -c k=v`, `git --git-dir=...`
	gitPrefix = `(?i)\bgit(?:\s+(?:-[cC]\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*\s+`

	dangerousCmdPatterns = []struct {
		re     *regexp.Regexp
		reason string
	}{
		// Strictly match `--force` or `-f` followed by space/EOL (ALLOWS `--force-with-lease`!) + `+ref` force push!
		{regexp.MustCompile(gitPrefix + `push\b[^\n]*(?:\s--force(?:\s|$)|\s-f(?:\s|$)|\s\+[A-Za-z0-9_./-]+(?:\s|$))`), "Refusing force-push (`git push --force` / `+ref`) — use `--force-with-lease` or ask the user explicitly"},
		{regexp.MustCompile(gitPrefix + `reset\b[^\n]*\s--hard(?:\s|$)`), "Refusing `git reset --hard` — destructive working-tree wipe"},
		{regexp.MustCompile(gitPrefix + `commit\b[^\n]*(?:\s--no-verify(?:\s|$)|\s-n(?:\s|$))`), "Refusing `git commit --no-verify` — do not bypass verification hooks"},
		{regexp.MustCompile(`(?i)(?:curl|wget)\s+[^|\n]+\|\s*(?:sudo\s+)?(?:/[a-z/]+/)?(?:sh|bash|zsh)\b`), "Refusing piped remote script execution (`curl|sh`)"},
		{regexp.MustCompile(`(?i)\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b`), "Refusing process-substituted remote script execution (`sh <(curl ...)`)"},
		{regexp.MustCompile(`(--updateSnapshot|--update-snapshots|--snapshot-update|UPDATE_SNAPS=1|INSTA_UPDATE=always|go\s+test\b[^\n]*\s-update(?:\s|$)|\b(?:jest|vitest)\b[^\n]*\s-u(?:\s|$))`), "Refusing snapshot auto-update flag — fix the failing logic or review snapshot changes explicitly"},
	}

	// Shell write/delete redirections targeting protected Loup policy files
	shellPolicyWriteRe = regexp.MustCompile(`(?i)(?:>|>>|\btee\b|\bsed\s+-i|\brm\b|\bmv\b|\bcp\b)[^\n|;&]*(?:loup\.toml|\.loup/(?:rules|sg-rules|languages)/|\.github/workflows/loup-check\.yml|\.gitlab-ci\.loup\.yml)`)

	pkgInstallPatterns = []struct {
		ecosystem string
		re        *regexp.Regexp
	}{
		{"npm", regexp.MustCompile(`\b(?:npm\s+(?:install|i|add)|pnpm\s+add|yarn\s+add)\s+([^\n|;&]+)`)},
		{"pypi", regexp.MustCompile(`\b(?:pip3?|uv\s+pip)\s+install\s+([^\n|;&]+)`)},
		{"crates", regexp.MustCompile(`\bcargo\s+add\s+([^\n|;&]+)`)},
		{"go", regexp.MustCompile(`\bgo\s+get\s+([^\n|;&]+)`)},
	}
)

// ParseEvent decodes hook stdin JSON defensively (empty/invalid stdin returns zero Event instead of crashing).
func ParseEvent(raw []byte) Event {
	var ev Event
	if len(raw) == 0 {
		return ev
	}
	_ = json.Unmarshal(raw, &ev)
	return ev
}

// ExtractCommand returns the shell command from either Claude/Codex `tool_input.command` or top-level `command`.
func (e Event) ExtractCommand() string {
	if e.Command != "" {
		return e.Command
	}
	for _, k := range []string{"command", "cmd"} {
		if v, ok := e.ToolInput[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// ExtractFilePath returns the target file path from `file_path`, `tool_input.file_path`, `path`, or `filePath`.
func (e Event) ExtractFilePath() string {
	if e.FilePath != "" {
		return e.FilePath
	}
	for _, k := range []string{"file_path", "path", "filePath", "target_file"} {
		if v, ok := e.ToolInput[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// isDestructiveRM checks flag-order-agnostic `rm` invocations (`rm -fr /`, `rm -r -f /etc`, `rm --recursive --force ../foo`).
func isDestructiveRM(cmdStr string) bool {
	for seg := range strings.FieldsFuncSeq(cmdStr, func(r rune) bool { return r == ';' || r == '|' || r == '&' || r == '\n' }) {
		fields := strings.Fields(seg)
		for i, tok := range fields {
			if tok != "rm" && !strings.HasSuffix(tok, "/rm") {
				continue
			}
			hasR, hasF := false, false
			for _, arg := range fields[i+1:] {
				if arg == "--" {
					continue
				}
				if strings.HasPrefix(arg, "--") {
					if arg == "--recursive" {
						hasR = true
					} else if arg == "--force" {
						hasF = true
					}
					continue
				}
				if strings.HasPrefix(arg, "-") && len(arg) > 1 {
					if strings.ContainsAny(arg[1:], "rR") {
						hasR = true
					}
					if strings.ContainsRune(arg[1:], 'f') {
						hasF = true
					}
					continue
				}
				if hasR && hasF {
					clean := strings.Trim(arg, `"'`)
					if clean == "/" || strings.HasPrefix(clean, "/") || clean == "~" || strings.HasPrefix(clean, "~/") ||
						strings.HasPrefix(clean, "$HOME") || strings.HasPrefix(clean, "${HOME}") ||
						clean == ".." || strings.HasPrefix(clean, "../") || clean == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}

// HandlePre enforces sub-20ms PreToolUse guardrails:
// 1. Blocks destructive shell commands, policy tampering, and opt-in slopsquatting 404s.
// 2. Transparently rewrites noisy test/build commands into `loup wrap -- ...` (for compatible agents, WITHOUT permissionDecision!).
// 3. Injects session-deduplicated JIT invariants (additionalContext) on Edit/Write with 0 AGENTS.md rules!
func HandlePre(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, httpClient *http.Client, endpoints verify.RegistryEndpoints) Decision {
	return HandlePreWithLookPath(ctx, repo, cfg, ev, httpClient, endpoints, nil)
}

// HandlePreWithLookPath is the testable entry point allowing lookPath injection for AutoWrapCommand.
func HandlePreWithLookPath(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, httpClient *http.Client, endpoints verify.RegistryEndpoints, lookPath func(string) (string, error)) Decision {
	if cmdStr := strings.TrimSpace(ev.ExtractCommand()); cmdStr != "" {
		if isDestructiveRM(cmdStr) {
			return Decision{Blocked: true, Message: "loup hook pre [BLOCK]: Refusing destructive recursive delete (`rm -rf`) targeting root/home/parent path", RuleIDs: []string{"HOOK_DESTRUCTIVE_CMD"}}
		}
		for _, p := range dangerousCmdPatterns {
			if p.re.MatchString(cmdStr) {
				return Decision{Blocked: true, Message: "loup hook pre [BLOCK]: " + p.reason, RuleIDs: []string{"HOOK_DESTRUCTIVE_CMD"}}
			}
		}
		if shellPolicyWriteRe.MatchString(cmdStr) && hasDirtyCodeFiles(ctx, repo) {
			return Decision{
				Blocked: true,
				Message: "loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing shell modification of protected Loup policy file while code files have uncommitted changes.",
				RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
			}
		}
		if cfg.Verify.PhantomPackageCheck && !cfg.IsOffline() {
			for _, pi := range pkgInstallPatterns {
				for _, m := range pi.re.FindAllStringSubmatch(cmdStr, -1) {
					for _, pkg := range extractInstallPkgNames(pi.ecosystem, m[1]) {
						if verify.ProbeSinglePackage404(ctx, pi.ecosystem, pkg, cfg.IsOffline(), httpClient, endpoints) {
							return Decision{
								Blocked: true,
								Message: fmt.Sprintf("loup hook pre [BLOCK] PHANTOM_PACKAGE_404: %s package %q returned HTTP 404 from official registry (possible slopsquatting).", pi.ecosystem, pkg),
								RuleIDs: []string{"PHANTOM_PACKAGE_404"},
							}
						}
					}
				}
			}
		}
		// Safe Auto-Wrap runs strictly AFTER all security/policy/slopsquatting checks!
		runInBg, _ := ev.ToolInput["run_in_background"].(bool)
		if cfg.Hooks.AutoWrap && !runInBg {
			if wrapped, ok := AutoWrapCommand(cmdStr, ev.Agent, lookPath); ok {
				return Decision{
					Blocked:    false,
					StdoutJSON: buildPreAutoWrapJSON(wrapped),
				}
			}
		}
	}

	if fp := ev.ExtractFilePath(); fp != "" && repo != nil {
		rel := toRepoRel(repo.TopLevel, fp)
		if rel != "" && verify.IsPolicyFile(rel) {
			if dirtyCode, ok := firstDirtyCodeFile(ctx, repo); ok {
				return Decision{
					Blocked: true,
					Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected policy file %q while code file %q has uncommitted changes.", rel, dirtyCode),
					RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
				}
			}
		}
		// Just-in-Time invariant injection (session-deduped, <= 250 tokens, 0 AGENTS.md rules!)
		if rel != "" && cfg.Hooks.JITContext {
			if jit := buildPreEditJITContext(ctx, repo, ev, rel); jit != "" {
				return Decision{
					Blocked:    false,
					StdoutJSON: buildHookAdditionalContextJSON("PreToolUse", jit),
				}
			}
		}
	}

	return Decision{}
}

func hasDirtyCodeFiles(ctx context.Context, repo *gitrepo.Repo) bool {
	_, ok := firstDirtyCodeFile(ctx, repo)
	return ok
}

func firstDirtyCodeFile(ctx context.Context, repo *gitrepo.Repo) (string, bool) {
	if repo == nil {
		return "", false
	}
	// Use DiffWorkingTree (includes untracked code files too, preventing untracked-file bypass!).
	if changes, err := repo.DiffWorkingTree(ctx, "HEAD"); err == nil {
		for _, ch := range changes {
			if !verify.IsPolicyFile(ch.Path) {
				return ch.Path, true
			}
		}
		return "", false
	}
	if dirty, err := repo.DirtyPaths(ctx); err == nil {
		for p := range dirty {
			if !verify.IsPolicyFile(p) {
				return p, true
			}
		}
	}
	return "", false
}

// HandlePost runs an instant diff-scoped check on a single edited file right after Edit/Write/afterFileEdit.
// Skips binaries, respects exclude_paths, and routes findings through verify.FinalizeFindings (honoring strict, scopes, disabled_rules, // loup:allow!).
func HandlePost(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, ev Event) Decision {
	if repo == nil {
		return Decision{}
	}
	rel := toRepoRel(repo.TopLevel, ev.ExtractFilePath())
	if rel == "" {
		return Decision{}
	}
	headBytes, err := repo.ReadWorkingFile(rel)
	if err != nil || len(headBytes) == 0 || verify.IsBinary(headBytes) {
		return Decision{}
	}
	baseBytes, _ := repo.ShowFile(ctx, "HEAD", rel)

	excluded := (len(cfg.Git.IncludePaths) > 0 && !rules.MatchAnyGlob(cfg.Git.IncludePaths, rel)) ||
		(len(cfg.Git.ExcludePaths) > 0 && rules.MatchAnyGlob(cfg.Git.ExcludePaths, rel))

	var findings []model.Finding
	var supp map[string]int
	var pairs []verify.FilePair

	if excluded {
		// Even on excluded files, ALWAYS run Unicode backdoor & lockfile integrity checks!
		tf, _ := verify.CheckTextFile(rel, baseBytes, headBytes)
		for _, f := range tf {
			if f.RuleID == "RULES_FILE_BACKDOOR" {
				findings = append(findings, f)
			}
		}
		findings = append(findings, verify.CheckLockfileIntegrity(rel, baseBytes, headBytes)...)
	} else {
		var tf []model.Finding
		tf, supp = verify.CheckTextFile(rel, baseBytes, headBytes)
		findings = append(findings, tf...)
		findings = append(findings, verify.CheckLockfileIntegrity(rel, baseBytes, headBytes)...)
		findings = append(findings, verify.CheckSilentFallbacks(rel, baseBytes, headBytes)...)

		if parser != nil {
			if _, ok := parser.Supports(rel); ok {
				var bf, hf *astcore.FileFacts
				if len(baseBytes) > 0 {
					bf, _ = parser.ParseFile(rel, baseBytes)
				}
				hf, _ = parser.ParseFile(rel, headBytes)
				pairs = []verify.FilePair{{Path: rel, Base: bf, Head: hf}}
				findings = append(findings, verify.CheckASTIntegrity(pairs)...)

				// Fast bounded-cache check (<= 512 KiB compressed, <= 500 files, excluding stale `rel`):
				// LSH clone hints + signature-change caller/test JIT notice!
				cachedFiles := loadBoundedPostFacts(repo, parser, rel)
				if len(cachedFiles) > 0 {
					findings = append(findings, verify.CheckCloneReuseHints(pairs, cachedFiles)...)
					if cfg.Hooks.JITContext {
						if changedSyms := detectExportedSignatureDelta(bf, hf); len(changedSyms) > 0 {
							graphFiles := cachedFiles
							if hf != nil {
								graphFiles = append(append([]*astcore.FileFacts(nil), cachedFiles...), hf)
							}
							g := graph.Build(repo.TopLevel, graphFiles)
							deps := g.DirectDependents(rel)
							paired := graph.FindPairedTests(g, graphFiles, nil, []string{rel})
							if len(deps) > 0 || len(paired) > 0 {
								var parts []string
								if len(deps) > 0 {
									if len(deps) > 5 {
										deps = append(deps[:5:5], fmt.Sprintf("+%d", len(deps)-5))
									}
									parts = append(parts, "direct dependents: ["+strings.Join(deps, ", ")+"]")
								}
								if len(paired) > 0 {
									if len(paired) > 4 {
										paired = append(paired[:4:4], fmt.Sprintf("+%d", len(paired)-4))
									}
									parts = append(parts, "paired tests: ["+strings.Join(paired, ", ")+"]")
								}
								findings = append(findings, model.Finding{
									RuleID:   "SIGNATURE_CHANGED_IMPACT",
									Category: "code-health",
									Severity: model.SevAdvisory,
									File:     rel,
									Line:     1,
									Message:  fmt.Sprintf("Exported signature changed (%s) — %s", strings.Join(changedSyms, ", "), strings.Join(parts, " | ")),
								})
							}
						}
					}
				}
			}
		}
	}

	// Route through shared FinalizeFindings so strict mode, scopes, disabled_rules, and +/-1 line `// loup:allow` work identically to `loup check`!
	headSHA, _ := repo.HeadSHA(ctx)
	final := verify.FinalizeFindings(findings, pairs, verify.Options{
		BaseRef:    "HEAD",
		CurrentSHA: headSHA,
		Config:     cfg,
	})

	var blockers []string
	var blockerIDs []string
	var advisories []string
	for _, f := range final {
		if f.OverriddenBy != "" {
			continue
		}
		line := fmt.Sprintf("[%s] %s %s:%d — %s", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
		if f.FixHint != "" {
			line += " (fix: " + f.FixHint + ")"
		}
		if f.Severity == model.SevBlocker {
			blockers = append(blockers, line)
			blockerIDs = append(blockerIDs, f.RuleID)
		} else {
			advisories = append(advisories, line)
		}
	}
	if len(blockers) > 0 {
		if len(blockers) > 5 {
			blockers = append(blockers[:5], fmt.Sprintf("...(+%d more blockers)", len(blockers)-5))
		}
		return Decision{
			Blocked: true,
			Message: "loup hook post [BLOCK]:\n" + strings.Join(blockers, "\n"),
			RuleIDs: blockerIDs,
		}
	}
	if len(supp) > 0 && len(advisories) == 0 {
		advisories = append(advisories, fmt.Sprintf("[ADVISORY] SUPPRESSION_ADDED in %s — avoid adding linter/type suppressions unless justified", rel))
	}
	if len(advisories) > 0 {
		shown := advisories
		if len(shown) > 3 {
			shown = shown[:3]
		}
		note := "loup hook post [NOTE]:\n" + strings.Join(shown, "\n")
		return Decision{
			Blocked:    false,
			StdoutJSON: buildHookAdditionalContextJSON("PostToolUse", note),
		}
	}
	return Decision{}
}

// HandleStop runs full `verify.Run` (with cached Graph & RepoFiles so boundary_deny, clones & cross-file cheats all run!)
// on the dirty working tree before the agent finishes.
// Strictly honors BOTH Claude/Codex `stop_hook_active` AND Cursor `loop_count > 0` to prevent infinite agent stop loops!
func HandleStop(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, ev Event) Decision {
	return HandleStopWithGraph(ctx, repo, cfg, parser, nil, nil, ev)
}

// HandleStopWithGraph passes the pre-indexed Graph and RepoFiles (parsed with HEAD-trusted parser) into verify.Run.
func HandleStopWithGraph(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, g *graph.Graph, repoFiles []*astcore.FileFacts, ev Event) Decision {
	if ev.StopHookActive || ev.LoopCount > 0 || repo == nil {
		return Decision{}
	}
	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil || len(changes) == 0 {
		return Decision{}
	}
	return HandleStopWithChanges(ctx, repo, cfg, parser, g, repoFiles, changes, ev)
}

// HandleStopWithChanges avoids duplicate DiffWorkingTree calls and loads custom rules strictly from committed HEAD!
func HandleStopWithChanges(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, g *graph.Graph, repoFiles []*astcore.FileFacts, changes []gitrepo.FileChange, ev Event) Decision {
	if ev.StopHookActive || ev.LoopCount > 0 || repo == nil || len(changes) == 0 {
		return Decision{}
	}
	customRules := loadHeadRules(ctx, repo)
	headSHA, _ := repo.HeadSHA(ctx)
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:     "HEAD",
		CurrentSHA:  headSHA,
		Config:      cfg,
		CustomRules: customRules,
		Graph:       g,
		RepoFiles:   repoFiles,
	})
	if err != nil || rep == nil || rep.BlockerCount == 0 {
		return Decision{}
	}
	var lines []string
	var ruleIDs []string
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		ruleIDs = append(ruleIDs, f.RuleID)
		if len(lines) < 6 {
			lines = append(lines, fmt.Sprintf("  [BLOCKER] %s %s:%d — %s", f.RuleID, f.File, f.Line, f.Message))
		}
	}
	return Decision{
		Blocked: true,
		Message: fmt.Sprintf("loup hook stop [BLOCK]: %d blocker(s) remain in working tree — fix before completing:\n%s", rep.BlockerCount, strings.Join(lines, "\n")),
		RuleIDs: ruleIDs,
	}
}

// toRepoRel resolves symlinks on BOTH repoRoot and target path so symlinks (`foo.toml -> loup.toml` or `leak -> /etc/passwd`)
// can NEVER bypass IsPolicyFile or read arbitrary host files!
func toRepoRel(repoRoot, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return ""
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return ""
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}

	var full string
	if filepath.IsAbs(rawPath) {
		full = filepath.Clean(rawPath)
	} else {
		full = filepath.Join(absRoot, filepath.FromSlash(rawPath))
	}

	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		// Target may not exist yet (e.g. Write tool creating a new file): resolve its parent directory!
		parentReal, pErr := filepath.EvalSymlinks(filepath.Dir(full))
		if pErr != nil {
			realFull = full
		} else {
			realFull = filepath.Join(parentReal, filepath.Base(full))
		}
	}

	rel, err := filepath.Rel(realRoot, realFull)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

func extractInstallPkgNames(ecosystem, rawArgs string) []string {
	var out []string
	skipNext := false
	for tok := range strings.FieldsSeq(rawArgs) {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if tok == "-r" || tok == "-c" || tok == "-e" || tok == "--registry" || tok == "--index-url" {
				skipNext = true
			}
			continue
		}
		tok = strings.Trim(tok, `"'`)
		if tok == "" || strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "/") || strings.Contains(tok, "://") {
			continue
		}
		switch ecosystem {
		case "npm":
			if idx := strings.LastIndexByte(tok, '@'); idx > 0 {
				tok = tok[:idx]
			}
		case "go":
			if mod, _, ok := strings.Cut(tok, "@"); ok {
				tok = mod
			}
		case "pypi", "crates":
			for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<", "@", "["} {
				if before, _, ok := strings.Cut(tok, sep); ok {
					tok = before
				}
			}
		}
		tok = cmp.Or(strings.TrimSpace(tok), "")
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

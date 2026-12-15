package hooks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	HeadSHA        string         `json:"-"`          // Populated from zero-fork OpenFast so PreToolUse avoids duplicate git rev-parse!
}

// Decision is the sub-20ms deterministic outcome of a hook invocation.
// Returns RuleIDs cleanly so Layer 8 cmd/loup can record telemetry without hooks importing analytics!
type Decision struct {
	Blocked           bool
	LoopBroken        bool     // True when 3-strike loop breaker triggered (logged to runs.jsonl!)
	LoopCount         int      // Consecutive repeat count for this session/target/rule
	Message           string   // Emitted to stderr (or agent-native JSON for Cursor) when Blocked == true
	StdoutJSON        string   // Optional structured JSON for stdout on exit 0 (updatedInput / additionalContext)
	AdditionalContext string   // Raw non-blocking JIT/post context text for agent-native dialect formatting
	TokensInjectedEst int      // Estimated tokens injected into agent context (for Net-Token Balance Sheet)
	RuleIDs           []string // Triggered blocker rule IDs for telemetry
}

// PreEditDesignCapsuleFunc is Seam S3 for Spec 12: returns a once-per-session Design System Capsule
// (<=880 chars) strictly on UI files in repos with semantic design tokens; nil until Spec 12 wires it.
var PreEditDesignCapsuleFunc func(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, relPath string) string

// FormatAgentOutput converts a Decision into the exact exit code, stdout, and stderr expected by each agent.
// - Cursor `stop` block: exit 0 + `{"followup_message": "..."}` (so Cursor actually re-prompts the agent!).
// - Cursor `pre` block: exit 0 + `{"permission": "deny", "user_message": "...", "agent_message": "..."}`.
// - Cursor `pre` allow with JIT: exit 0 + `{"permission": "allow", "additional_context": "..."}`.
// - Claude / Codex / OpenCode: exit 2 + stderr on block; exit 0 + StdoutJSON on allow.
func FormatAgentOutput(agent, phase string, dec Decision) (exitCode int, stdout string, stderr string) {
	if strings.EqualFold(strings.TrimSpace(agent), "cursor") {
		switch strings.ToLower(strings.TrimSpace(phase)) {
		case "stop":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"followup_message": dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "", ""
		case "pre":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"permission":    "deny",
					"user_message":  "Blocked by Loup guardrail",
					"agent_message": dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			if dec.StdoutJSON != "" {
				return model.ExitOK, dec.StdoutJSON, ""
			}
			if dec.AdditionalContext != "" {
				raw, _ := json.Marshal(map[string]any{
					"permission":         "allow",
					"additional_context": dec.AdditionalContext,
				})
				return model.ExitOK, string(raw), ""
			}
			// Never emit a blind `{"permission":"allow"}` passthrough on Cursor shell hooks
			// (let Cursor's own user-approval policy govern when Loup neither blocks nor rewrites!).
			return model.ExitOK, "{}", ""
		case "post":
			if dec.Blocked {
				return ExitHookBlock, "", dec.Message
			}
			if dec.AdditionalContext != "" {
				raw, _ := json.Marshal(map[string]any{
					"additional_context": dec.AdditionalContext,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "", ""
		}
	}
	if dec.Blocked {
		return ExitHookBlock, "", dec.Message
	}
	if dec.StdoutJSON != "" {
		return model.ExitOK, dec.StdoutJSON, ""
	}
	if dec.Message != "" {
		return model.ExitOK, "", dec.Message
	}
	return model.ExitOK, "", ""
}

var (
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

// IsPatchTool reports whether this hook invocation is a Codex/OpenCode unified patch tool (`apply_patch`).
func (e Event) IsPatchTool() bool {
	tn := strings.ToLower(strings.TrimSpace(e.ToolName))
	return tn == "apply_patch" || tn == "patch"
}

// isReadOnlyTool reports whether the tool is strictly read-only (must NEVER trigger edit guards, JIT markers, or PostToolUse).
func isReadOnlyTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "read", "read_file", "view_file", "glob", "grep", "ripgrep", "rg", "ls", "list", "list_dir", "find", "search", "webfetch", "websearch":
		return true
	}
	return false
}

// ExtractCommand returns the shell command from either Claude/Codex `tool_input.command` or top-level `command`.
// Returns empty string for `apply_patch` so patch diff payloads inside `tool_input.command` are never treated as shell commands!
func (e Event) ExtractCommand() string {
	if e.IsPatchTool() {
		return ""
	}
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

// ExtractFilePath returns the first target file path from `file_path`, `tool_input`, or Codex `apply_patch`.
func (e Event) ExtractFilePath() string {
	paths := e.ExtractFilePaths()
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

// ExtractFilePaths returns all target file paths for single-file edit tools AND multi-file Codex `apply_patch` payloads!
func (e Event) ExtractFilePaths() []string {
	if e.IsPatchTool() {
		var rawPatch string
		for _, k := range []string{"patch", "patchText", "input", "command", "diff"} {
			if v, ok := e.ToolInput[k].(string); ok && v != "" {
				rawPatch = v
				break
			}
		}
		if rawPatch == "" {
			rawPatch = e.Command
		}
		if paths := parseApplyPatchPaths(rawPatch); len(paths) > 0 {
			return paths
		}
	}
	if e.FilePath != "" {
		return []string{e.FilePath}
	}
	for _, k := range []string{"file_path", "path", "filePath", "target_file"} {
		if v, ok := e.ToolInput[k].(string); ok && v != "" {
			return []string{v}
		}
	}
	return nil
}

// parseApplyPatchPaths extracts all file paths touched by a Codex `apply_patch` payload
// (`*** Update File:`, `*** Add File:`, `*** Delete File:`, `*** Move to:`).
func parseApplyPatchPaths(raw string) []string {
	if raw == "" {
		return nil
	}
	prefixes := []string{
		"*** Update File:",
		"*** Add File:",
		"*** Delete File:",
		"*** Move to:",
	}
	seen := make(map[string]bool)
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		for _, pref := range prefixes {
			if strings.HasPrefix(trimmed, pref) {
				p := strings.TrimSpace(strings.TrimPrefix(trimmed, pref))
				if p != "" && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				break
			}
		}
	}
	return out
}

// PackageProber checks whether a package returns HTTP 404 (possible slopsquatting).
// Injected as a callback so internal/hooks stays cleanly decoupled from net/http!
type PackageProber func(ctx context.Context, ecosystem, pkg string, privReg verify.PrivateRegistryConfig) bool

// HandlePre enforces sub-20ms PreToolUse guardrails:
// 1. Blocks destructive shell commands, policy tampering, and opt-in slopsquatting 404s.
// 2. Transparently rewrites bare PATH allowlisted test/build/lint commands into `loup wrap -- ...`.
// 3. Injects session-deduplicated JIT invariants (additionalContext) on Edit/Write/apply_patch with 0 AGENTS.md rules!
func HandlePre(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, prober PackageProber) Decision {
	return HandlePreWithLookPath(ctx, repo, cfg, ev, prober, nil)
}

// HandlePreWithLookPath is the testable entry point allowing lookPath injection for AutoWrapCommand.
func HandlePreWithLookPath(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, prober PackageProber, lookPath func(string) (string, error)) Decision {
	cmdStr := strings.TrimSpace(ev.ExtractCommand())
	if isReadOnlyTool(ev.ToolName) && cmdStr == "" {
		return Decision{}
	}
	wrapPreBlock := func(target string, dec Decision) Decision {
		if repo != nil && dec.Blocked {
			sessKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel)
			return applyHookLoopBreaker(repo.CacheDir(), sessKey, target, dec)
		}
		return dec
	}
	if cmdStr != "" {
		if blocked, reason := checkDestructiveShellCommand(cmdStr); blocked {
			return wrapPreBlock(cmdStr, Decision{Blocked: true, Message: "loup hook pre [BLOCK]: " + reason, RuleIDs: []string{"HOOK_DESTRUCTIVE_CMD"}})
		}
		if checkShellPolicyWrite(cmdStr, cfg.Verify.BaselinePath) && hasDirtyCodeFiles(ctx, repo) {
			return wrapPreBlock(cmdStr, Decision{
				Blocked: true,
				Message: "loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing shell modification of protected Loup policy file while code files have uncommitted changes.",
				RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
			})
		}
		// Block shell-heredoc `apply_patch << 'EOF'` touching policy files alongside code edits!
		if repo != nil && strings.Contains(cmdStr, "*** ") {
			if dec := checkBatchPolicyTampering(ctx, repo, parseApplyPatchPaths(cmdStr), cfg.Verify.BaselinePath); dec.Blocked {
				return wrapPreBlock(cmdStr, dec)
			}
		}
		if cfg.Verify.PhantomPackageCheck && !cfg.IsOffline() {
			privReg := verify.LoadTrustedPrivateRegistries(ctx, repo, "HEAD", "")
			probe := prober
			if probe == nil {
				probe = func(pCtx context.Context, ecosystem, pkg string, pr verify.PrivateRegistryConfig) bool {
					return verify.ProbeSinglePackage404WithPrivate(pCtx, ecosystem, pkg, cfg.IsOffline(), nil, verify.DefaultRegistryEndpoints(), pr)
				}
			}
			for _, pi := range pkgInstallPatterns {
				for _, m := range pi.re.FindAllStringSubmatch(cmdStr, -1) {
					for _, pkg := range extractInstallPkgNames(pi.ecosystem, m[1]) {
						if probe(ctx, pi.ecosystem, pkg, privReg) {
							return wrapPreBlock(cmdStr, Decision{
								Blocked: true,
								Message: fmt.Sprintf("loup hook pre [BLOCK] PHANTOM_PACKAGE_404: %s package %q returned HTTP 404 from official registry (possible slopsquatting).", pi.ecosystem, pkg),
								RuleIDs: []string{"PHANTOM_PACKAGE_404"},
							})
						}
					}
				}
			}
		}
		// Safe Auto-Wrap runs strictly AFTER all security/policy/slopsquatting checks!
		runInBg, _ := ev.ToolInput["run_in_background"].(bool)
		if cfg.Hooks.AutoWrap && !runInBg {
			if wrapped, ok := AutoWrapCommandWithRepo(ctx, repo, cmdStr, ev.Agent, lookPath); ok {
				if outJSON := buildPreAutoWrapJSON(wrapped, ev.ToolInput, ev.Agent, ev.HookEventName, cfg.Hooks.AutoWrapAllow); outJSON != "" {
					return Decision{
						Blocked:    false,
						StdoutJSON: outJSON,
					}
				}
			}
		}
	}

	if fps := ev.ExtractFilePaths(); len(fps) > 0 && repo != nil {
		if dec := checkBatchPolicyTampering(ctx, repo, fps, cfg.Verify.BaselinePath); dec.Blocked {
			return wrapPreBlock(strings.Join(fps, ","), dec)
		}
		var rels []string
		for _, fp := range fps {
			if rel := toRepoRel(repo.TopLevel, fp); rel != "" {
				rels = append(rels, rel)
			}
		}
		// Shift-Left: parallel worktree dirty-file collision notice + explicit-only HEAD-trusted invariants
		// + dedicated once-per-session Design Capsule slot (Seam S3 / Spec 12)!
		if len(rels) > 0 && cfg.Hooks.JITContext {
			var jitParts []string
			totalLen := 0
			for _, rel := range rels {
				if wtWarn := checkSiblingWorktreeCollision(ctx, repo, rel); wtWarn != "" {
					jitParts = append(jitParts, wtWarn)
					totalLen += len(wtWarn)
				}
				if len(jitParts) >= 3 || totalLen >= 900 {
					break
				}
				if jit := buildPreEditJITContext(ctx, repo, cfg, ev, rel); jit != "" {
					jitParts = append(jitParts, jit)
					totalLen += len(jit)
				}
			}
			// Dedicated once-per-session slot for Design System Capsule (never clipped by KB/rules!).
			if PreEditDesignCapsuleFunc != nil && (cfg.Hooks.JITDesignCapsule == nil || *cfg.Hooks.JITDesignCapsule) {
				for _, rel := range rels {
					if capText := PreEditDesignCapsuleFunc(ctx, repo, cfg, ev, rel); capText != "" {
						jitParts = append(jitParts, capText)
						break
					}
				}
			}
			if len(jitParts) > 0 {
				combined := strings.Join(jitParts, "\n")
				return Decision{
					Blocked:           false,
					StdoutJSON:        buildHookAdditionalContextJSON("PreToolUse", combined),
					AdditionalContext: combined,
					TokensInjectedEst: max(1, (len(combined)+3)/4),
				}
			}
		}
	}

	return Decision{}
}

func checkBatchPolicyTampering(ctx context.Context, repo *gitrepo.Repo, rawPaths []string, extraPolicy ...string) Decision {
	extraSet := make(map[string]bool, len(extraPolicy))
	for _, ep := range extraPolicy {
		if n := strings.ToLower(strings.TrimSpace(filepath.ToSlash(ep))); n != "" {
			extraSet[n] = true
		}
	}
	var policyRel, batchCodeRel string
	for _, fp := range rawPaths {
		rel := toRepoRel(repo.TopLevel, fp)
		if rel == "" {
			continue
		}
		if verify.IsPolicyFile(rel) || extraSet[strings.ToLower(rel)] {
			if policyRel == "" {
				policyRel = rel
			}
		} else if batchCodeRel == "" {
			batchCodeRel = rel
		}
	}
	if policyRel == "" {
		return Decision{}
	}
	if batchCodeRel != "" {
		return Decision{
			Blocked: true,
			Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected policy file %q in the same patch as code file %q.", policyRel, batchCodeRel),
			RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
		}
	}
	if dirtyCode, ok := firstDirtyCodeFile(ctx, repo); ok {
		return Decision{
			Blocked: true,
			Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected policy file %q while code file %q has uncommitted changes.", policyRel, dirtyCode),
			RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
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

// HandlePost runs an instant diff-scoped check on edited file(s) right after Edit/Write/apply_patch/afterFileEdit.
// Skips read-only tools & binaries, enforces secrets/lockfile/backdoor even on exclude_paths,
// checks SQL migration safety + generated hand-edit + AST integrity, and routes through verify.FinalizeFindings!
func HandlePost(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, ev Event) Decision {
	if repo == nil || isReadOnlyTool(ev.ToolName) {
		return Decision{}
	}
	rawPaths := ev.ExtractFilePaths()
	if len(rawPaths) == 0 {
		return Decision{}
	}
	var rels []string
	seenRel := make(map[string]bool, len(rawPaths))
	for _, fp := range rawPaths {
		rel := toRepoRel(repo.TopLevel, fp)
		if rel != "" && !seenRel[rel] {
			seenRel[rel] = true
			rels = append(rels, rel)
		}
	}
	if len(rels) == 0 {
		return Decision{}
	}
	// Batch-load HEAD blobs in ONE git subprocess when editing >1 file (e.g. apply_patch)!
	var batchBase map[string][]byte
	if len(rels) > 1 {
		specs := make([]string, len(rels))
		for i, rel := range rels {
			specs[i] = "HEAD:" + filepath.ToSlash(rel)
		}
		if b, bErr := repo.BatchShowFiles(ctx, specs); bErr == nil {
			batchBase = b
		}
	}

	var findings []model.Finding
	var pairs []verify.FilePair

	for _, rel := range rels {
		headBytes, err := repo.ReadWorkingFile(rel)
		if err != nil || len(headBytes) == 0 || verify.IsBinary(headBytes) {
			continue
		}
		var baseBytes []byte
		if batchBase != nil {
			baseBytes = batchBase["HEAD:"+filepath.ToSlash(rel)]
		} else {
			baseBytes = loadHeadBlobCached(ctx, repo, rel)
		}

		excluded := (len(cfg.Git.IncludePaths) > 0 && !rules.MatchAnyGlob(cfg.Git.IncludePaths, rel)) ||
			(len(cfg.Git.ExcludePaths) > 0 && rules.MatchAnyGlob(cfg.Git.ExcludePaths, rel))

		if excluded {
			// Even on excluded files, ALWAYS run Unicode backdoor, raw secrets, & lockfile integrity checks!
			tf, _ := verify.CheckTextFile(rel, baseBytes, headBytes)
			for _, f := range tf {
				if f.RuleID == "RULES_FILE_BACKDOOR" {
					findings = append(findings, f)
				}
			}
			findings = append(findings, verify.CheckSecretsOnly(rel, baseBytes, headBytes)...)
			findings = append(findings, verify.CheckLockfileIntegrity(rel, baseBytes, headBytes)...)
			continue
		}

		// Single-pass LCS across text security, lockfile, silent fallback, secrets, and SQL safety!
		postTextFindings, _ := verify.CheckPostTextSinglePass(rel, baseBytes, headBytes, cfg.Verify.SQLDialect)
		findings = append(findings, postTextFindings...)
		if genF := verify.CheckGeneratedHandEdit(rel, baseBytes, headBytes, rels); genF != nil {
			findings = append(findings, *genF)
		}

		if parser != nil {
			if _, ok := parser.Supports(rel); ok {
				var bf, hf *astcore.FileFacts
				if len(baseBytes) > 0 {
					bf, _ = parser.ParseFile(rel, baseBytes)
				}
				hf, _ = parser.ParseFile(rel, headBytes)
				pair := verify.FilePair{Path: rel, Base: bf, Head: hf}
				pairs = append(pairs, pair)
				findings = append(findings, verify.CheckASTIntegrity([]verify.FilePair{pair})...)

				// Lean PostToolUse: only load bounded facts cache + graph when an exported signature actually changed
				// (keeps routine mid-edit hooks <50ms while preserving SIGNATURE_CHANGED_IMPACT JIT!).
				if cfg.Hooks.JITContext {
					if changedSyms := detectExportedSignatureDelta(bf, hf); len(changedSyms) > 0 {
						cachedFiles := loadBoundedPostFacts(repo, parser, rel)
						if len(cachedFiles) > 0 {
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

	// Only spawn `git rev-parse HEAD` when LOUP_ALLOW_ONCE is actually set (saves 1 git spawn on 99.9% of edits!).
	headSHA := ""
	if len(findings) > 0 && os.Getenv("LOUP_ALLOW_ONCE") != "" {
		headSHA, _ = repo.HeadSHA(ctx)
	}
	final := verify.FinalizeFindings(findings, pairs, verify.Options{
		BaseRef:         "HEAD",
		CurrentSHA:      headSHA,
		Stage:           string(verify.StageLocal),
		SkipUnusedAllow: true,
		Config:          cfg,
	})

	var blockers []string
	var blockerIDs []string
	var advisories []string
	for _, f := range final {
		if f.OverriddenBy != "" || isMidEditDeferredRule(f.RuleID) {
			continue
		}
		line := fmt.Sprintf("[%s] %s %s:%d — %s", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
		if f.FixHint != "" {
			line += " (fix: " + f.FixHint + ")"
		}
		if f.Severity == model.SevBlocker {
			blockers = append(blockers, line)
			blockerIDs = append(blockerIDs, f.RuleID)
		} else if f.RuleID == "SIGNATURE_CHANGED_IMPACT" || f.RuleID == "DUPLICATE_HELPER_REUSE" {
			// Quiet mid-edit PostToolUse: only surface actionable impact/clone notes!
			advisories = append(advisories, line)
		}
	}
	if len(blockers) > 0 {
		if len(blockers) > 5 {
			blockers = append(blockers[:5], fmt.Sprintf("...(+%d more blockers)", len(blockers)-5))
		}
		sessKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel)
		dec := Decision{
			Blocked: true,
			Message: "loup hook post [BLOCK]:\n" + strings.Join(blockers, "\n"),
			RuleIDs: blockerIDs,
		}
		return applyHookLoopBreaker(repo.CacheDir(), sessKey, rels[0], dec)
	}
	if len(advisories) > 0 {
		shown := advisories
		if len(shown) > 3 {
			shown = shown[:3]
		}
		note := "loup hook post [NOTE]:\n" + strings.Join(shown, "\n")
		return Decision{
			Blocked:           false,
			StdoutJSON:        buildHookAdditionalContextJSON("PostToolUse", note),
			AdditionalContext: note,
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
	return HandleStopWithKB(ctx, repo, cfg, parser, g, repoFiles, nil, changes, ev)
}

// HandleStopWithKB runs full verify.Run on the dirty working tree INCLUDING KBNotes integrity checks!
func HandleStopWithKB(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, g *graph.Graph, repoFiles []*astcore.FileFacts, kbNotes []model.KBNote, changes []gitrepo.FileChange, ev Event) Decision {
	if ev.StopHookActive || ev.LoopCount > 0 || repo == nil || len(changes) == 0 {
		return Decision{}
	}
	customRules := loadHeadRules(ctx, repo)
	headSHA, _ := repo.HeadSHA(ctx)
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:     "HEAD",
		CurrentSHA:  headSHA,
		Stage:       string(verify.StageLocal),
		Config:      cfg,
		CustomRules: customRules,
		Graph:       g,
		RepoFiles:   repoFiles,
		KBNotes:     kbNotes,
	})
	if err != nil || rep == nil {
		return Decision{}
	}
	if rep.BlockerCount == 0 {
		return Decision{} // Strictly silent on clean Stop (zero stderr noise on exit 0!)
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
	stopDec := Decision{
		Blocked: true,
		Message: fmt.Sprintf("loup hook stop [BLOCK]: %d blocker(s) remain in working tree — fix before completing:\n%s", rep.BlockerCount, strings.Join(lines, "\n")),
		RuleIDs: ruleIDs,
	}
	sessKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel)
	sortedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		sortedPaths = append(sortedPaths, filepath.ToSlash(ch.Path))
	}
	slices.Sort(sortedPaths)
	sortedPaths = slices.Compact(sortedPaths)
	if len(sortedPaths) > 12 {
		sortedPaths = sortedPaths[:12]
	}
	return applyHookLoopBreaker(repo.CacheDir(), sessKey, "stop:"+strings.Join(sortedPaths, ","), stopDec)
}

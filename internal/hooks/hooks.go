package hooks

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

var (
	pkgInstallPatterns = []struct {
		ecosystem string
		re        *model.LazyRegexp
	}{
		{"npm", model.NewLazyRegexp(`\b(?:npm\s+(?:install|i|add)|pnpm\s+add|yarn\s+add)\s+([^\n|;&]+)`)},
		{"pypi", model.NewLazyRegexp(`\b(?:pip3?|uv\s+pip)\s+install\s+([^\n|;&]+)`)},
		{"crates", model.NewLazyRegexp(`\bcargo\s+add\s+([^\n|;&]+)`)},
		{"go", model.NewLazyRegexp(`\bgo\s+get\s+([^\n|;&]+)`)},
	}
)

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
		// North Star Law: 0ms and 0 tokens on read-only tools.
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
			return wrapPreBlock(cmdStr, Decision{
				Blocked: true,
				Message: "loup hook pre [BLOCK] HOOK_DESTRUCTIVE_CMD: " + reason + "\n  fix: " + verify.FormatBlockerAction("HOOK_DESTRUCTIVE_CMD", "", true),
				RuleIDs: []string{"HOOK_DESTRUCTIVE_CMD"},
			})
		}
		if checkShellHookConfigWrite(cmdStr) {
			return wrapPreBlock(cmdStr, Decision{
				Blocked: true,
				Message: "loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing shell modification or uninstall of Loup hook configuration.\n  fix: " + verify.FormatBlockerAction("RULE_TAMPERING_IN_CODE_COMMIT", "", true),
				RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
			})
		}
		if checkShellPolicyWrite(cmdStr, cfg.Verify.BaselinePath) && hasDirtyCodeFiles(ctx, repo) {
			return wrapPreBlock(cmdStr, Decision{
				Blocked: true,
				Message: "loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing shell modification of protected Loup policy file while code files have uncommitted changes.\n  fix: " + verify.FormatBlockerAction("RULE_TAMPERING_IN_CODE_COMMIT", "", true),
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
								Message: fmt.Sprintf("loup hook pre [BLOCK] PHANTOM_PACKAGE_404: %s package %q returned HTTP 404 from official registry (possible slopsquatting).\n  fix: %s", pi.ecosystem, pkg, verify.FormatBlockerAction("PHANTOM_PACKAGE_404", "", true)),
								RuleIDs: []string{"PHANTOM_PACKAGE_404"},
							})
						}
					}
				}
			}
		}
		// Record `*bash*` sentinel for non-readonly shell commands so Bash-only edits NEVER skip Stop/SubagentStop!
		if repo != nil && !isPureReadOnlyShellCommand(cmdStr) {
			if sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID)); sessID != "" {
				RecordSessionEditedPaths(repo.CacheDir(), sessID, []string{"*bash*"})
			}
		}
		// Safe Auto-Wrap runs strictly AFTER all security/policy/slopsquatting checks with a tight UX deadline!
		runInBg, _ := ev.ToolInput["run_in_background"].(bool)
		if cfg.Hooks.AutoWrap && !runInBg {
			uxCtx, uxCancel := context.WithTimeout(ctx, preToolUXBudget())
			wrapped, ok := AutoWrapCommandWithRepo(uxCtx, repo, cmdStr, ev.Agent, lookPath)
			uxCancel()
			if ok {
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
		if sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID)); len(rels) > 0 && sessID != "" {
			RecordSessionEditedPaths(repo.CacheDir(), sessID, rels)
		}
		// Shift-Left: parallel worktree dirty-file collision notice + explicit-only HEAD-trusted invariants
		// + opt-in Design Capsule, strictly sharing ONE <=250-token (<=960 chars) budget and <=3 injections/session cap.
		if len(rels) > 0 && cfg.Hooks.JITContext && AgentSupportsAdditionalContext(ev.Agent) {
			sessKey := resolveHookSessionKey(repo, ev)
			if !sessionJITLimitReached(repo.CacheDir(), sessKey) {
				const maxPreToolJITChars = 960 // <= ~240-250 tokens hard ceiling across ALL JIT sources
				var jitParts []string
				totalLen := 0
				uxCtx, uxCancel := context.WithTimeout(ctx, preToolUXBudget())
				for _, rel := range rels {
					if len(jitParts) >= 3 || totalLen >= maxPreToolJITChars || uxCtx.Err() != nil {
						break
					}
					if jit := buildPreEditJITContext(uxCtx, repo, cfg, ev, rel); jit != "" {
						jitParts = append(jitParts, jit)
						totalLen += len(jit)
					}
				}
				uxCancel()
				if len(jitParts) > 0 {
					combined := strings.Join(jitParts, "\n")
					if len(combined) > maxPreToolJITChars {
						combined = strings.TrimSpace(truncateHookUTF8(combined, maxPreToolJITChars-3)) + "..."
					}
					recordSessionJITInjection(repo.CacheDir(), sessKey)
					return Decision{
						Blocked:           false,
						StdoutJSON:        buildHookAdditionalContextJSON("PreToolUse", combined),
						AdditionalContext: combined,
						TokensInjectedEst: max(1, (len(combined)+3)/4),
					}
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
		// Unconditionally protect agent hook configs & .git/hooks/* EVEN on a clean working tree!
		if verify.IsAgentHookConfigFile(rel) {
			return Decision{
				Blocked: true,
				Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected Loup hook configuration %q.\n  fix: %s", rel, verify.FormatBlockerAction("RULE_TAMPERING_IN_CODE_COMMIT", "", true)),
				RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
			}
		}
		if verify.IsPolicyFile(rel) || extraSet[strings.ToLower(rel)] {
			if policyRel == "" {
				policyRel = rel
			}
		} else if !verify.IsPolicyDocCompanion(rel) && batchCodeRel == "" {
			batchCodeRel = rel
		}
	}
	if policyRel == "" {
		return Decision{}
	}
	if batchCodeRel != "" {
		return Decision{
			Blocked: true,
			Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected policy file %q in the same patch as code file %q.\n  fix: %s", policyRel, batchCodeRel, verify.FormatBlockerAction("RULE_TAMPERING_IN_CODE_COMMIT", "", true)),
			RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
		}
	}
	secCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if dirtyCode, ok := firstDirtyCodeFile(secCtx, repo); ok {
		return Decision{
			Blocked: true,
			Message: fmt.Sprintf("loup hook pre [BLOCK] RULE_TAMPERING_IN_CODE_COMMIT: refusing edit to protected policy file %q while code file %q has uncommitted changes.\n  fix: %s", policyRel, dirtyCode, verify.FormatBlockerAction("RULE_TAMPERING_IN_CODE_COMMIT", "", true)),
			RuleIDs: []string{"RULE_TAMPERING_IN_CODE_COMMIT"},
		}
	}
	return Decision{}
}

func preToolUXBudget() time.Duration {
	if runtime.GOOS == "windows" {
		return 150 * time.Millisecond
	}
	return 40 * time.Millisecond
}

func hasDirtyCodeFiles(ctx context.Context, repo *gitrepo.Repo) bool {
	// Dedicated 1500ms budget for security policy-tampering check (never fail-open on 40ms/150ms UX budget!).
	secCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	_, ok := firstDirtyCodeFile(secCtx, repo)
	return ok
}

func firstDirtyCodeFile(ctx context.Context, repo *gitrepo.Repo) (string, bool) {
	if repo == nil {
		return "", false
	}
	// Single-call DiffWorkingTreeFast (includes untracked code files too, preventing untracked-file bypass!).
	changes, err := repo.DiffWorkingTreeFast(ctx)
	if err == nil {
		for _, ch := range changes {
			if !verify.IsPolicyFile(ch.Path) && !verify.IsPolicyDocCompanion(ch.Path) {
				return ch.Path, true
			}
		}
		return "", false
	}
	if ctx.Err() != nil {
		// Fail closed on security policy-tampering check timeout (never allow policy edit when git status timed out!).
		return "<git-timeout>", true
	}
	if dirty, dErr := repo.DirtyPaths(ctx); dErr == nil {
		for p := range dirty {
			if !verify.IsPolicyFile(p) && !verify.IsPolicyDocCompanion(p) {
				return p, true
			}
		}
	} else if ctx.Err() != nil {
		return "<git-timeout>", true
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
	if cmdStr := strings.TrimSpace(ev.ExtractCommand()); cmdStr != "" && !isPureReadOnlyShellCommand(cmdStr) {
		if sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID)); sessID != "" {
			RecordSessionEditedPaths(repo.CacheDir(), sessID, []string{"*bash*"})
		}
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
	postRawByPath := make(map[string][]byte, len(rels))

	for _, rel := range rels {
		headBytes, err := repo.ReadWorkingFile(rel)
		if err != nil || len(headBytes) == 0 || verify.IsBinary(headBytes) {
			continue
		}
		postRawByPath[filepath.ToSlash(rel)] = headBytes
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

				// Opt-in PostToolUse Nudge (zero facts.cbor.zst load, zero graph.Build!):
				// read strictly from precomputed jit-index.json and emit a 1-line <=35-tok nudge
				// ONLY when an exported signature changed on a file with >= 3 consumers!
				if cfg.Hooks.JITContext && AgentSupportsAdditionalContext(ev.Agent) {
					if changedSyms := detectExportedSignatureDelta(bf, hf); len(changedSyms) > 0 {
						sessKey := resolveHookSessionKey(repo, ev)
						sigKey := shortSHA256(rel + "|" + strings.Join(changedSyms, ","))[:12]
						sigMarker := filepath.Join(repo.CacheDir(), fmt.Sprintf("hook-sig-%s-%s.mark", shortSHA256(sessKey)[:12], sigKey))
						alreadySent := false
						if st, mErr := os.Stat(sigMarker); mErr == nil && time.Since(st.ModTime()) < 2*time.Hour {
							alreadySent = true
						}
						if !alreadySent {
							if ent, ok := LookupJITIndex(repo.CacheDir(), rel); ok && len(ent.Dependents) >= 3 {
								markHookSeenMarker(repo.CacheDir(), sigMarker, time.Now())
								symLabel := changedSyms[0]
								if len(changedSyms) > 1 {
									symLabel = fmt.Sprintf("%s+%d", changedSyms[0], len(changedSyms)-1)
								}
								findings = append(findings, model.Finding{
									RuleID:   "SIGNATURE_CHANGED_IMPACT",
									Category: "code-health",
									Severity: model.SevAdvisory,
									File:     rel,
									Line:     1,
									Message:  fmt.Sprintf("Signature %s changed (%d deps) -> loup ctx --impact %s", symLabel, len(ent.Dependents), rel),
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
	verify.AttachBuiltInFixes(final, postRawByPath)

	var blockers []string
	var blockerIDs []string
	var blockerFiles []string
	var blockerSnips []string
	var advisories []string
	hasNoBypass := false
	for _, f := range final {
		if f.OverriddenBy != "" || isMidEditDeferredRule(f.RuleID) {
			continue
		}
		line := fmt.Sprintf("[%s] %s %s:%d — %s", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
		if f.Severity == model.SevBlocker {
			if f.HardBlocker || f.NoInlineWaiver {
				hasNoBypass = true
			}
			line += " (fix: " + verify.FormatBlockerAction(f.RuleID, f.FixHint, false) + ")"
		} else if f.FixHint != "" {
			line += " (fix: " + f.FixHint + ")"
		}
		if hint := hookAutoFixHint(f); hint != "" {
			line += hint
		}
		if f.Severity == model.SevBlocker {
			snip := buildBlockerSnippet(repo, f.File, f.Line)
			blockerSnips = append(blockerSnips, f.File+":"+snip)
			if rel := filepath.ToSlash(strings.TrimSpace(f.File)); rel != "" {
				blockerFiles = append(blockerFiles, rel)
			}
			if len(blockers) < 5 {
				line += snip
			}
			blockers = append(blockers, line)
			blockerIDs = append(blockerIDs, f.RuleID)
		} else if f.RuleID == "SIGNATURE_CHANGED_IMPACT" {
			// Quiet mid-edit PostToolUse: emit at most ONE compact 1-line nudge (<=35 tok)!
			if len(advisories) == 0 {
				advisories = append(advisories, f.Message)
			}
		}
	}
	if len(blockers) > 0 {
		if len(blockers) > 5 {
			blockers = append(blockers[:5], fmt.Sprintf("...(+%d more blockers)", len(blockers)-5))
		}
		if hasNoBypass {
			blockers = append(blockers, "Note: "+verify.DefaultNoBypassNote)
		}
		sessKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel)
		dec := Decision{
			Blocked: true,
			Message: "loup hook post [BLOCK]:\n" + strings.Join(blockers, "\n"),
			RuleIDs: blockerIDs,
		}
		slices.Sort(blockerFiles)
		blockerFiles = slices.Compact(blockerFiles)
		if len(blockerFiles) > 12 {
			blockerFiles = blockerFiles[:12]
		}
		slices.Sort(blockerSnips)
		contentHash := shortSHA256(strings.Join(blockerSnips, "\n"))
		return applyHookLoopBreakerWithHash(repo.CacheDir(), sessKey, "post:"+strings.Join(blockerFiles, ","), contentHash, dec)
	}
	if len(advisories) > 0 {
		note := "loup nudge: " + advisories[0]
		if len(note) > 140 {
			note = note[:137] + "..."
		}
		return Decision{
			Blocked:           false,
			StdoutJSON:        buildHookAdditionalContextJSON("PostToolUse", note),
			AdditionalContext: note,
			TokensInjectedEst: max(1, (len(note)+3)/4),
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

// HandleStopDiffOnly runs strictly diff-only, O(changed_files), EFPR < 1% verification for `loup hook stop`
// (North Star §4: zero full-repo indexing, zero CSR graph build, zero heuristic complexity/health/taint/UI-slop).
func HandleStopDiffOnly(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, changes []gitrepo.FileChange, ev Event) Decision {
	return HandleStopDiffOnlyWithRaw(ctx, repo, cfg, parser, changes, nil, ev)
}

// HandleStopDiffOnlyWithRaw reuses pre-read working-tree file bytes from ComputeStopCleanFingerprintWithRaw
// so Stop never reads the same dirty files from disk twice.
func HandleStopDiffOnlyWithRaw(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, changes []gitrepo.FileChange, preloadedRaw map[string][]byte, ev Event) Decision {
	if ev.StopHookActive || ev.LoopCount > 0 || repo == nil || len(changes) == 0 {
		return Decision{}
	}
	if IsReadOnlySubagentStop(repo, ev, false) {
		return Decision{}
	}
	rep, err := verify.RunStopDiffOnly(ctx, repo, parser, changes, verify.Options{
		BaseRef:             "HEAD",
		CurrentSHA:          ev.HeadSHA,
		Stage:               string(verify.StageLocal),
		Config:              cfg,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		SkipUnusedAllow:     true,
		PreloadedWorkingRaw: preloadedRaw,
	})
	if err != nil || rep == nil || rep.BlockerCount == 0 {
		return Decision{}
	}
	return formatStopBlockerDecision(repo, rep, changes, ev)
}

// IsReadOnlyTool reports whether toolName is a non-mutating inspection tool (safe to skip PostToolUse parsing).
func IsReadOnlyTool(toolName string) bool {
	return isReadOnlyTool(toolName)
}

func truncateHookUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// HandleStopWithKB runs full verify.Run on the dirty working tree INCLUDING KBNotes integrity checks!
func HandleStopWithKB(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, g *graph.Graph, repoFiles []*astcore.FileFacts, kbNotes []model.KBNote, changes []gitrepo.FileChange, ev Event) Decision {
	if ev.StopHookActive || ev.LoopCount > 0 || repo == nil || len(changes) == 0 {
		return Decision{}
	}
	customRules := loadHeadRules(ctx, repo)
	headSHA := ev.HeadSHA
	if headSHA == "" {
		headSHA, _ = repo.HeadSHA(ctx)
	}
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             "HEAD",
		CurrentSHA:          headSHA,
		Stage:               string(verify.StageLocal),
		Config:              cfg,
		CustomRules:         customRules,
		Graph:               g,
		RepoFiles:           repoFiles,
		KBNotes:             kbNotes,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
	})
	if err != nil || rep == nil || rep.BlockerCount == 0 {
		return Decision{} // Strictly silent on clean Stop (zero stderr noise on exit 0!)
	}
	return formatStopBlockerDecision(repo, rep, changes, ev)
}

func formatStopBlockerDecision(repo *gitrepo.Repo, rep *verify.Report, _ []gitrepo.FileChange, ev Event) Decision {
	var lines []string
	var ruleIDs []string
	var blockerFiles []string
	var snips []string
	hasNoBypass := false
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		if f.HardBlocker || f.NoInlineWaiver {
			hasNoBypass = true
		}
		ruleIDs = append(ruleIDs, f.RuleID)
		if rel := filepath.ToSlash(strings.TrimSpace(f.File)); rel != "" {
			blockerFiles = append(blockerFiles, rel)
		}
		snip := buildBlockerSnippet(repo, f.File, f.Line)
		snips = append(snips, f.File+":"+snip)
		if len(lines) < 6 {
			action := verify.FormatBlockerAction(f.RuleID, f.FixHint, false)
			entry := fmt.Sprintf("  [BLOCKER] %s %s:%d — %s (fix: %s)", f.RuleID, f.File, f.Line, f.Message, action)
			if hint := hookAutoFixHint(f); hint != "" {
				entry += hint
			}
			entry += snip
			lines = append(lines, entry)
		}
	}
	if rep.BlockerCount > len(lines) {
		lines = append(lines, fmt.Sprintf("  ...(+%d more blockers)", rep.BlockerCount-len(lines)))
	}
	if hasNoBypass {
		lines = append(lines, "Note: "+verify.DefaultNoBypassNote)
	}
	stopDec := Decision{
		Blocked: true,
		Message: fmt.Sprintf("loup hook stop [BLOCK]: %d blocker(s) remain in working tree — fix before completing:\n%s", rep.BlockerCount, strings.Join(lines, "\n")),
		RuleIDs: ruleIDs,
	}
	sessKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel)
	slices.Sort(blockerFiles)
	blockerFiles = slices.Compact(blockerFiles)
	if len(blockerFiles) > 12 {
		blockerFiles = blockerFiles[:12]
	}
	slices.Sort(snips)
	contentHash := shortSHA256(strings.Join(snips, "\n"))
	return applyHookLoopBreakerWithHash(repo.CacheDir(), sessKey, "stop:"+strings.Join(blockerFiles, ","), contentHash, stopDec)
}

func hookAutoFixHint(f model.Finding) string {
	if f.Fix == nil {
		return ""
	}
	if astcore.IsTestFile(f.File) || astcore.IsTestHelperFile(f.File) {
		return " [autofixable: loup check --fix --fix-tests]"
	}
	return " [autofixable: loup check --fix]"
}

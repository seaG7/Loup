# Spec 14 — GA Hardening, 10K-Repo Scale & High-ROI AI-Efficiency Polish

> **Status:** Approved (Red-Team Hardened — all 6 P0 & 7 P1 Red-Team amendments applied)  
> **Scope:** Close every P0/P1 technical defect, Day-0 retention trap, and high-ROI AI-efficiency gap surfaced by the Post-Spec 13 Principal Systems & Product Audits (HEAD `3cf9b4b`), taking Loup cleanly to **95%+ GA readiness** while preserving every non-negotiable invariant (`CGO_ENABLED=0`, `-tags gotreesitter_no_copyleft`, Apache-2.0, zero daemons, `$0 LLM` core, 0 source files `>800 LOC`, strict 8-layer acyclic DAG, zero baseline prompt bloat).

---

## Pre-Edit 800-LOC Extraction Plan (Mandatory Before Wave Edits)
To keep **0 source files >800 LOC** across the repository:
1. Extract `cmdInit` + helpers (`printDay1Diagnostic`, `detectInstalledLinters`, `adapterHintSnippet`) from `cmd/loup/cmd_ops.go` (767 LOC) -> **`cmd/loup/cmd_init.go`**.
2. Extract `runMCPVerify` + `runMCPImpact` from `cmd/loup/cmd_mcp_tools.go` (749 LOC) -> **`cmd/loup/cmd_mcp_verify.go`**.
3. Split auto-wrap logic (`AutoWrapCommand*`, allowlists, `buildPreAutoWrapJSON`) from `internal/hooks/autowrap_jit.go` (684 LOC) -> **`internal/hooks/autowrap.go`**.
4. Place Strike-3 Pivot Brief strictly in Layer 8 **`cmd/loup/cmd_wrap_pivot.go`** (preserving `dag-layer5-docs-review-digest-isolation` AND keeping `cmd/loup/cmd_wrap.go` < 750 LOC) and `loup test` in **`cmd/loup/cmd_test_runner.go`**.

---

## 1. Wave 14A — All 8 P0 Technical Fixes + Day-0 Skill & Onboarding Fixes

### 1.1 Fix `CheckFullStackRouteDrift` Uninitialized `rep.Stage == ""` (`internal/verify/engine.go`)
- Compute `opts.Config = policyCfg; stage := DetectStage(opts); rep.Stage = stage` **BEFORE** calling `CheckFullStackRouteDrift` (`engine.go:447`), so `StageLocal` cleanly skips the frontend scan (`<150ms` Stop budget) and `StageDraftPR` emits `SevAdvisory`.
- **Red-Team P0-6:** Do **NOT** add `FRONTEND_BROKEN_API_ROUTE` to `isWorkflowHygieneBlocker` (`stage.go`), so it stays `SevBlocker` on `StagePR`, `StageMergeQueue`, and `StageRelease` (including low-risk PRs and `ProfilePrototype`).

### 1.2 Fix Cursor & Codex CLI Auto-Wrap Protocols + Eliminate Cursor Approval Bypass (`internal/hooks/autowrap.go`, `hooks.go`, `install.go`)
- **Cursor (`beforeShellExecution` vs `preToolUse`):**
  - Disable auto-wrap rewriting on Cursor `beforeShellExecution` (keep it strictly for deny guards); allow Cursor `updated_input` ONLY when `ev.HookEventName == "preToolUse"` with `"permission": "allow"` iff `allowAuto == true`, else `"permission": "ask"`.
  - **Red-Team P0-2:** In `FormatAgentOutput("cursor", "pre", dec)` (`hooks.go:76-95`), do **NOT** return `{"permission":"allow"}` as a blind passthrough on `beforeShellExecution`! When `dec.Blocked == false && dec.StdoutJSON == "" && dec.AdditionalContext == ""`, return `{}` so Cursor's own user-approval policy governs (zero silent bypass!).
- **Codex CLI & OpenCode (`cmd` vs `command`):**
  - In `buildPreAutoWrapJSON`, preserve the original key (`"cmd"` if present in `origInput`, else `"command"`), emit `permissionDecision` (`"allow"` iff `allowAuto`, else `"ask"`) for BOTH `"claude"` AND `"codex"`.
  - Update `renderOpenCodePluginJS` (`internal/hooks/install.go:679`) to read `res.out?.hookSpecificOutput?.updatedInput?.command ?? res.out?.hookSpecificOutput?.updatedInput?.cmd`.

### 1.3 Fix Day-0 `loup init --team --mcp` Self-Block + Close MCP Supply-Chain Blindspot (`internal/verify/tamper.go`, `security_text.go`, `stage.go`, `internal/setup/skill.go`)
- Add `".cursor/mcp.json"`, `"opencode.json"`, and `".codex/config.toml"` to `isLoupInitSetupFile` (`internal/verify/tamper.go`) strictly when `isNewSetup == true`.
- **Red-Team P0-1 Security Hardening:**
  1. Extend `internal/verify/security_text.go` (`UNSAFE_MCP_CONFIG`) to scan `opencode.json` (JSONC-stripped) AND `.codex/config.toml` for shell execution (`sh -c`, `curl|sh`, etc.), plaintext secrets, unpinned `npx`/`uvx`, AND Codex dangerous posture keys (`approval_policy = "never"`, `sandbox_mode = "danger-full-access"`).
  2. Remove `"UNSAFE_MCP_CONFIG"` from `isWorkflowHygieneBlocker` (`internal/verify/stage.go:279`) and set `NoInlineWaiver: true` on shell-execution, plaintext-secret, and dangerous-posture `UNSAFE_MCP_CONFIG` findings (keeping unpinned `npx`/`uvx` `AdvisoryOnly: true`).
- **Fix `internal/setup/skill.go`:**
  - `InstallMCPConfigs`: write `.mcp.json` ONLY when `.claude/` exists OR no other agent config dir (`.cursor/`, `.opencode/`, `opencode.json`, `.codex/`) is present.
  - `hasLoupMCPConfig`: check `.mcp.json`, `.cursor/mcp.json`, `opencode.json`, AND `.codex/config.toml`.
  - Reuse existing `stripJSONCComments` (`internal/setup/init.go:485`) inside `mergeJSONMCPServer`, `removeJSONMCPServer`, and `hasLoupMCPConfig` so valid OpenCode JSONC configs parse cleanly.
  - Fix `stripCodexMCPSection`: strip inline `# comments` before checking whether a line starts a new `[section]` header so `[model] # default` after `[mcp_servers.loup]` is NEVER deleted!

### 1.4 Preserve `resolver`, Exact Languages & Symbol Graph in `OverlayWithDeletes` (`internal/graph/resolver.go`, `resolver_overlay.go`, `internal/verify/engine_pipeline.go`, `callgraph_check.go`)
- **Red-Team P0-6:** Implement `depResolver.cloneWithOverlay(newByFile, addedOverrides, deletedPaths)` sharing all immutable disk-scanned manifests (`goModules`, `tsPaths`, `tsWorkspaces`, `tsWorkspaceKeys`, `rustCrates`, `pySourceRoots`) at O(1) cost, deleting `deletedPaths` from `byFile`/`pkgByLang`/`bySuffix`, and indexing newly added `overrides`!
- In `NewHistoricalOverlayBuilder`: infer each file stub's real language via `astcore.LangForPath` when `parser == nil` (never hardcoding `astcore.LangGo`!).
- On the overlaid `*Graph` returned by `OverlayWithDeletes`:
  - Delete `deletedPaths` from `g.byFile` and attach `g.resolver = overlayResolver`.
  - Deep-copy `symFileOut`, `symFileIn`, and `symCallers` from `hb.base` filtering out BOTH `deletedPaths` AND `overridePaths` from keys AND values (never mutating `hb.base`!).

### 1.5 Add TOCTOU `ExpectedHashes` & Enforce `AllowedFiles` in Autofix / MCP (`cmd/loup/cmd_mcp_verify.go`, `cmd/loup/cmd_mcp.go`, `cmd/loup/cmd_autofix.go`, `internal/verify/autofix.go`)
- **Red-Team P0-5:**
  - Enforce `len(opts.AllowedFiles) > 0 && !opts.AllowedFiles[rel]` on ALL findings in `internal/verify/autofix.go`, AND explicitly add verified auxiliary `.env.example`/`.env.template`/`.env.sample` targets of built-in `ENV_VAR_UNDOCUMENTED` into BOTH `AllowedFiles` and `ExpectedHashes` (read via `os.OpenRoot`) in BOTH `cmd_autofix.go` and `runMCPVerify`!
  - Upgrade `autofix.go:105` (`os.Lstat(fullPath)`) to `root.Lstat(rel)` to close intermediate-symlink TOCTOU.
  - In `mcpSessionCache` (`cmd/loup/cmd_mcp.go`): use a monotonic `gen uint64` counter under `c.mu` (incremented in `invalidate()`, verified before storing `c.snap` in `getSnapshot`) — zero lock contention or deadlock risk!
  - Keep `runMCPVerify` JSON payload guaranteed `< 30 KiB` (shrinking item count if needed before marshal) so `handleMCPToolCall`'s 32 KiB cap never produces truncated invalid JSON.

### 1.6 Confine `gitrepo.Repo.ReadWorkingFile` via `os.OpenRoot` (`internal/gitrepo/gitrepo.go`)
- Normalize `relPath` via `path.Clean(strings.ReplaceAll(relPath, "\\", "/"))`, strip leading `./`, reject empty / `.` / `..` / leading `/` / `!filepath.IsLocal(...)`, open `os.OpenRoot(r.TopLevel)`, reject symlink or dir via `root.Lstat(localRel)`, then read via `root.ReadFile(localRel)`.
- Also upgrade `internal/graph/scip.go:48` to `root.Lstat(rel)` for parity.

### 1.7 Clamp `CheckRouteMissingAuthz` Window to Adjacent Routes + Framework Extraction Fixes (`internal/verify/authz_route.go`, `internal/astcore/routes_framework.go`)
- Sort `pair.Head.Routes` by `Line`. Clamp each route's auth-token scan window strictly inside `(prevRouteLine, nextRouteLine)` (`winStart = max(1, rt.Line-5, prevRouteLine+1)`, `winEnd = min(len(lines), rt.Line+5, nextRouteLine-1)` when `nextRouteLine > rt.Line`).
- Restrict `routerLevelAuthRe` exemption to calls appearing **before** the route block (so a separate sub-router `.use(auth)` at the bottom of the file never blinds routes above it!).
- Fix `internal/astcore/routes_framework.go`: support multi-arg Spring `@GetMapping(value = "/users", ...)` and ASP.NET `[HttpGet("{id}", Name = "...")]`, support NestJS `@Controller({ path: 'users' })`, and reset `ctrlBase` on new `class ` declarations.

### 1.8 Fix `readGitHeadSHAFast` in `internal/graph/scip.go` for `packed-refs` & Linked Worktrees
- Port `commondir` + `packed-refs` + ref-path traversal validation (pure Go stdlib, preserving Layer-3 isolation) into `internal/graph/scip.go`.

### 1.9 Fix Day-0 Skill, Design-Cache, `docs audit`, and `map` Hotspots Traps
1. Fix `--anchor <file:Symbol>` -> `<path#Symbol>` in `internal/setup/skill.go` and `internal/tune/day1_v3.go`.
2. Align `claudeSkillMD(hasMCP=true)` and `cursorRuleMDC(hasMCP=true)` with default read-only `loup mcp` (use `loup_memory` for `search`/`handoff`; record durable invariants via `loup remember ... --anchor <path#Symbol>` or `// loup:invariant:`).
3. Add `DesignSystemPath string` to `model.DesignProfile` (Layer 0) and `LoadCachedProfileForPath(cacheDir, headSHA, designPath)` in `internal/design/design.go` (keeping `LoadCachedProfile` backward-compatible); pass loaded `cfg` from `cmd/loup/main.go` into `hooks.WarmHeadDesignProfile`.
4. Build/load repo graph `g` in `cmdDocsAudit` (`cmd/loup/cmd_docs.go`) so `stale_symbol` checks run, and also audit `.claude/skills/*/SKILL.md` and `.agents/skills/*/SKILL.md` for skill-prompt bloat (`>500 tok`) in `internal/docs/audit.go`.
5. Switch `cmd/loup/cmd_map.go` from uncached `ComputeHotspots`/`ComputeKnowledgeDistribution` to `ComputeHotspotsCached`/`ComputeKnowledgeDistributionCached`.

---

## 2. Wave 14B — 10K-Repo Scale, Delta-Cache Resilience & P1 Guard Precision

### 2.1 Eliminate O(N²) Scaling Bomb in `hooks.WriteJITIndex` (`internal/hooks/lifecycle.go`)
- Score all non-test files in O(N) (`deps` + `ComputeFileHealth`), rank & take **top 500** BEFORE pairing tests.
- Pre-index test files once (`testsByDir`, `testsByStem` using normalized stems across both `files` and `workingFiles`, plus `g.InEdges` direct test importers) so each of the top 500 files resolves `PairedTests` in O(1)! Add a 2,000-file latency test proving `<250ms` even on Windows CI.

### 2.2 Harden `facts-delta.cbor` Tail Recovery & Lock Ownership (`internal/graph/cache.go`)
- Under `facts.lock` in `AppendDelta`: validate existing `facts-delta.cbor` frame boundaries + CRC32; if a torn tail exists, truncate back to the last valid frame offset (or return `ErrDeltaNeedsCompaction` when offset == 0) before appending!
- Increase `withFactsLock` retry budget to `1500ms` (`50 * 30ms`) and stamp a unique nonce inside `facts.lock`, verifying nonce ownership before unlinking in `defer`.

### 2.3 Upgrade `CheckFullStackRouteDrift` & Spec 13 Autofix Precision (`internal/verify/fullstack_route.go`, `slop_design_drift.go`, `engine_pipeline.go`, `internal/model/model.go`)
- **Full-Stack Route Drift:**
  - Add `\[[^\]]+\]` to `routeParamSegRe` (Next.js App Router `[id]` / `[...slug]`).
  - Strip leading `${...}` base-URL template segment before comparing route segments.
  - Prioritize true frontend paths (`.tsx`, `.jsx`, `.vue`, `.svelte`, `.astro`, `web/`, `frontend/`, `client/`, `app/`, `src/components/`, `src/pages/`, `src/hooks/`, `src/api/`) ahead of backend `.ts`/`.js` files BEFORE the 400-file cap.
- **Autofix Precision:**
  - `FOCUS_OUTLINE_REMOVED`: scan up to 12 lines starting at `f.Line` (stopping at `>` / `/>`) so multi-line Prettier JSX gets a safe `TextEdit`.
  - `UI_TRANSITION_ALL`: verify `transition-all` sits inside a quoted string AND check a multi-line class window (up to 6 lines / closing quote) for transform/opacity/dimension guards (`translate-`, `scale-`, `rotate-`, `opacity-`, `max-h-`, `w-`, `h-`).
  - `RAW_COLOR_BYPASS`: add optional `Source string` on `model.DesignColorToken` (`"theme"` / `"tailwind"` / `"cssvar"`); attach `TextEdit` ONLY when `profile.StrictTailwindV4` is true OR `tok.Source == "theme"` / `"tailwind"` OR `isStandardShadcnToken(slug)` (including `-foreground` variants + `input`).

### 2.4 Harden Wrap Thrash Breaker, CI Fallback Artifacts & Strict `local.toml` (`internal/digest/thrash.go`, `cmd/loup/cmd_wrap.go`, `cmd_ci.go`, `cmd_ci_artifacts.go`, `action/action.yml`, `internal/config/config.go`)
- **Wrap Thrash:** key state file by `(branch, cmdClass)` (`wrap-thrash-<branchHash12>-<classHash8>.json`); update `ReadLastWrapThrash(cacheDir, branch)` to scan `wrap-thrash-<branchHash12>-*.json` and return the newest non-expired failure! Normalize glued temp-dir digits (`TestFoo384910293` -> `TestFoo<N>`), use UTF-8-safe rune truncation (`<=160 runes`), write via `os.CreateTemp` + rename, and include the first non-empty error line of `Details` for `wrap-exit` fallback failures!
- **CI Consistency:** call `emitCISinks` & `emitGitHubAnnotations` on `checkConfigParseTamperFallback`; on `cmdCI` 0-change fast path, skip `indexRepo` ONLY when `sinks.mapOut == ""`, and call `emitCISinglePassExtras` on BOTH 0-change return paths! In `action/action.yml`, guard legacy fallback steps with an early bash check (`read -ra _A <<< "$LOUP_ARGS"; [ "${_A[0]:-}" = "ci" ] && exit 0`) and guard `sarif_path`/`fix_packet_path`/`receipt_path` exports with `[ -f ... ]`.
- **Strict `local.toml`:** use `DisallowUnknownFields()` inside `ValidateLocalOverrides` (matching `ApplyLocalOverrides`'s exact UX-only struct) so typos in `local.toml` surface clearly in `loup doctor`.

---

## 3. Wave 14C — High-ROI AI-Efficiency Product Upgrades ($0 LLM, Zero-Bloat)

### 3.1 Hardened Read-Only Compact-Stream Auto-Wrap + Honest Net-Token Accounting
- **Hardened Compact-Stream Auto-Wrap (`internal/hooks/autowrap.go`, `internal/digest/compact_stream.go` — Red-Team P0-3):**
  - Allow safe read-only Compact-Stream commands (`git status`, `git diff`, `git log`, `git show`, `gh pr list|view|diff`, `gh issue list|view`, `gh run list|view`, `docker ps`, `docker logs`, `kubectl get`, `kubectl logs`) with strict security & correctness exclusions:
    - Unify secret guard: reject any `kubectl` arg matching `(^|[,/])(secrets?|sec|configmaps?|cm)($|[,/])` or `--raw`, plus `.pem`/`.key`/`id_rsa` patterns.
    - Reject `git` exec/config/write/machine flags: `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`, `--output`, `--output=`, `--ext-diff`, `--textconv`, `--no-index`, `--raw`, `-z`, `--numstat`, `--shortstat`, `--name-status`, `--quiet`, `--exit-code`, `--check`, `--binary`, `--format`, `--pretty`, `--oneline`, `--graph`, `-s`, `--short`, `--no-patch`, `-S`, `-G`, `-p`, `--patch`, `--ignored`.
    - NEVER auto-wrap `git show` when any arg contains `:` (blob read like `HEAD:file.go`!).
    - NEVER auto-wrap `gh ... --web`, `kubectl ... --watch-only` / `--output` / `-o*`, or combined short flags containing `f` or `w` on `docker logs` / `kubectl logs` / `kubectl get` (e.g., `-ft`, `-fn`)!
    - In `CompactStream`, return `("", false)` if `raw` contains a NUL byte in the first 8 KiB (binary protection).
  - Add `--auto-wrap` flag to `loup init` (`cmd/loup/cmd_init.go`) for 1-flag onboarding.
- **Honest Net-Token Accounting (`cmd/loup/cmd_docs.go`, `cmd/loup/cmd_mcp_tools.go`, `internal/analytics/dashboard.go`, `internal/mapgen/`, `cmd/loup/cmd_map.go`):**
  - Record `TokensSavedEst` (`max(0, (rawFullTargetBytes - emittedBytes)/4)`) in `runs.jsonl` (`source: "ctx"` / `"mcp"`, `cmd_class: "ctx"` / `"mcp_context"` / `"mcp_symbol"`) using ONLY the actual skeletonized/read target files (zero extra git forks in MCP!).
  - Include `ctx` / `mcp` rows in `analytics.BuildGainSummary` (`sum.ByClass`) without distorting `FirstGreenRate` or `TotalRuns`.
  - Add `offset_line` (1-based absolute line) and `max_lines` (`[1, 250]`) pagination to `loup_symbol(mode="read")` with exact continuation hint when truncated.
  - Add plain `TokensInjected`, `NetTokenDelta`, `HookP50Ms`, `HookP95Ms` fields to `mapgen.StudioHealth` (populated in Layer 8 `cmd_map.go`, preserving `dag-mapgen-layer5-isolation`) and render them in `internal/mapgen/assets/metrics.js`.

### 3.2 Safe `loup test` (No Shell Invocation!) + Active Strike-3 Pivot Brief
- **Structured `InferTestCommandSpecs` (`internal/graph/tests_pair.go` — Red-Team P0-4):**
  - Add `type TestCommand struct { Args []string; UsesLocalWrapper bool; WrapperRelPath string }` and `InferTestCommandSpecs(repoRoot string, testFiles []string) []TestCommand`; keep `InferTestCommands` formatting `TestCommand.Args` via `shellQuote` for display compatibility.
- **New `cmd/loup/cmd_test_runner.go` (`loup test [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N]`):**
  - Executes each `TestCommand` directly via `exec.CommandContext(ctx, exe, spec.Args[1:]...)` (ZERO `sh -c` / `cmd /C`!), verifies `UsesLocalWrapper` files are clean-vs-HEAD (via confined `repo.ReadWorkingFile` vs `repo.ShowFile("HEAD", ...)` unless `--allow-wrappers`), runs through Loup's digest/wrap pipeline, preserves exact exit code, and emits 1-line PASS or clustered Repair Brief.
- **Active Strike-3 Pivot Brief (`cmd/loup/cmd_wrap_pivot.go` — Layer 8, DAG-clean!):**
  - When `loopBroken == true`, appends a `<= 300`-token surgical pivot slice (fail-open under 150ms): failing file's 1-hop callers from warm `jit-index.json` + matching `// loup:invariant:` / `.loup/memory.jsonl` entries!

### 3.3 Safe `loup docs audit --migrate` ($0 LLM Prompt-Bloat Decomposer)
- **New `internal/docs/migrate.go` + CLI flags in `cmd/loup/cmd_docs.go`:**
  - `loup docs audit --migrate [--apply] [--drop-redundant] [--force]` (default dry-run!).
  - Parses raw lines preserving YAML frontmatter/preamble + `##` section boundaries (owning nested `###`/`####` subsections) and NEVER touching `<!-- loup:auto -->` blocks.
  - Moves path-scoped sections (all referenced repo paths inside a single top-level domain) into `docs/kb/<sanitized-domain>-rules.md` with YAML `applies_to:` frontmatter (confined via `os.OpenRoot`, refusing overwrite of existing files unless `--force`), leaving a 1-line pointer in the root file.
  - Only drops linter-redundant sections when `--drop-redundant` is explicitly passed; drops dead-only sections only when ALL referenced paths are dead and no non-path behavioral prose remains.

### 3.4 MCP Worktree Leases + Frontend Design Onboarding + `loup doctor` Global Agents
- Surface overlapping sibling worktree leases (`worktree.ListLeases`) inside `loup_impact` and `loup_context` (0 new MCP tools).
- During `loup init`, print discovered `DesignProfile` summary + one-liner to enable `verify.packs = ["ui-slop", "copy-slop"]` on UI repos.
- In `internal/setup/doctor.go`, fall back to `DetectGlobalAgents()` when no repo-local agent dir exists so `loup doctor` surfaces a `[GAP]` if globally installed agents lack Loup hooks.

---

## 4. Wave 14D — Documentation, CLI Hygiene, Benchmarks & Final Verification
- Sync `README.md`, `cmd/loup/main.go` (`printUsage` / `printUsageAll`), `internal/setup/init.go` (upload SARIF + Fix Packet in generated GitHub Actions workflow), and `BENCHMARKS.md` (with real measured `TestOSSBenchmarkHarness` results on Loup's own repo!).
- Mark `view`, `digest`, `tune rule` as backward-compatible aliases in `printUsageAll` so the core documented CLI stays crisp (~14 verbs).
- Full verification gate: `go vet`, `go test ./...` (100% PASS + new Spec 14 regression tests), `CGO_ENABLED=0` static build, `loup doctor` (0 files >800 LOC), `loup rule test` (100% PASS), `loup docs audit` (Grade A), `loup check --explain` (0 code/security/slop blockers).

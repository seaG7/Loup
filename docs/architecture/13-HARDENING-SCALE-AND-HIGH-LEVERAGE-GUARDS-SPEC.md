# Spec 13: Production Hardening, Incremental Scale, Multi-Agent Ergonomics & High-Leverage AI Guards

**Status:** Architectural Specification (Red-Team Hardened — Ready for Implementation)
**Scope:** Closes every P0 bug, security gap, and architectural inconsistency surfaced by the full 82.5K-LOC layer-by-layer audit; upgrades caching, CST parsing, and DAG cleanliness for 10K+ file repos; hardens strict config/rule validation and multi-agent UX (Claude, Codex, Cursor, OpenCode); and adds four high-leverage 2026–2027 AI-development guardrails (Wrap-Level Test-Thrash Loop Breaker, Missing Authz Middleware Detector, Full-Stack Route Contract Drift, and expanded deterministic `--fix` + MCP `loup_verify` auto-fix).
**Non-Negotiable Constraints:**
- Pure Go (`CGO_ENABLED=0`), Apache-2.0 (`-tags gotreesitter_no_copyleft`), zero daemons, zero CDNs, `$0 LLM` core.
- Strict compliance with all 8 DAG boundary rules in `.loup/rules/loup-dag.toml` and `0` source files > 800 LOC (`loup doctor`).
- 100% backward-compatible `loup.toml` `version = 1` schema (unknown keys fail loudly or warn clearly; explicit empty slices preserved).
- Zero-regression guarantee: no baseline prompt bloat, `<20ms` warm `PreToolUse`, `<35ms` `PostToolUse`, `<150ms` warm `Stop` (fail-open).

---

## 1. Wave 13A — P0 Critical Bugs, Security Boundaries & CI/Release Hygiene

Every item in Wave 13A fixes a live correctness, security, FP, or cross-platform bug verified in code:

### 1.1 Fix Code-Corrupting Built-In Autofixes (`internal/verify/engine_pipeline.go`)
- **`buildRemoveTestOnlyEdit` (line 136):** Match `fit(` and `fdescribe(` ONLY at a valid identifier start boundary (preceding char is start-of-line or non-`[A-Za-z0-9_$.]`) so `profit(x)` is NEVER corrupted into `proit(x)`!
- **`buildStripInvisibleRuneEdit` (line 156):** Strip **all** dangerous invisible runes on the flagged line (single line-span replacement covering the cleaned line) instead of only the first rune.

### 1.2 Fix Design Capsule Windows Timeout, Monorepo CSS Truncation & Trigger Leaks
- **Priority-Ordered Design File Discovery (`internal/design/design.go`, `internal/verify/trusted.go`, `internal/hooks/design_jit.go`):**
  - Introduce `design.PriorityRank(relPath, explicitDesignMD string) int` sorting candidates BEFORE applying `MaxCSSFiles` (`64`) / `MaxCSSTotalBytes` (`1 MiB`):
    - Rank 0: explicit `design_system_path`, `DESIGN.md`, `docs/DESIGN.md`, `tailwind.config.*`
    - Rank 1: canonical token/theme stylesheets (`globals.css`, `tokens.css`, `theme.css`, `variables.css`, `app.css`, `index.css`)
    - Rank 2: Next.js/React font variable files (`layout.tsx`, `fonts.ts`, `_app.tsx`)
    - Rank 3: remaining `*.css` / `*.scss`
  - Guarantees monorepos with 200+ component CSS modules NEVER drop `DESIGN.md`, `tailwind.config.ts`, or `globals.css`!
- **Eliminate 15ms Windows Cold-Start Failure & Redundant `git rev-parse` (`internal/hooks/design_jit.go`, `internal/design/design.go`, `cmd/loup/cmd_hook.go`, `cmd/loup/main.go`):**
  - Pass `headSHA` already resolved by `OpenFast` on `hooks.Event.HeadSHA` (`json:"-"`) so `buildPreEditDesignCapsule` performs **0** `git.exe` spawns on warm cache hits!
  - Pre-warm `design-profile-<headSHA[:12]>.json` inside `indexRepo` / `loup init` / `loup check` / `loup hook stop`; prune stale `design-profile-*.json` files inside `design.SaveCachedProfile`.
  - On a true cold miss (no cache yet), raise the cold discovery deadline from `15ms` to `120ms` (enough for 2 `git.exe` spawns on Windows once per `headSHA`) and persist the cache immediately so subsequent UI edits hit `<0.5ms`.
- **Wire `DesignCapsule` into MCP `loup_context` & Fix Word-Boundary Trigger (`cmd/loup/cmd_mcp_tools.go`, `cmd/loup/cmd_docs.go`):**
  - Pass `DesignCapsule` inside `mcpContextTool` (`cmd_mcp_tools.go`) whenever targets include a UI file or UI task keyword.
  - Replace naive `strings.Contains(lowTask, "ui")` in `cmd_docs.go:356` with strict word-boundary token matching (`\b(?:ui|css|tailwind|component|button|modal|frontend|badge|card|theme|design)\b` or `page.tsx`/`layout.tsx`) so `"build"`, `"suite"`, `"require"`, `"quick"` NEVER falsely trigger Design Capsule discovery!

### 1.3 Move Multi-Line JSX UI Checks to Pooled CST (`internal/verify/slop_ui_mech.go`)
- Eliminate Prettier multi-line JSX false positives by upgrading `FOCUS_OUTLINE_REMOVED`, `USELESS_HOVER_NON_INTERACTIVE`, `CLICKABLE_NON_INTERACTIVE`, and `UNLABELED_ICON_BUTTON` to inspect full `jsx_opening_element` / `jsx_self_closing_element` / `jsx_element` CST spans from `cstByPath` (when `.tsx`/`.jsx` CST is available), falling back to a 3-line element window for `.vue`/`.svelte`/`.html`/`.css`.
- Result: `<button\n  className="outline-none\n    focus-visible:ring-2"\n>` produces **0** false-positive blockers, and multi-line `<button>\n  <TrashIcon />\n</button>` is accurately caught!
- Refine `CHATBOT_RESIDUE` (`internal/verify/slop_code.go`): match assistant transcript leaks in **comments, Markdown prose, and top-level docstrings**, while exempting quoted prompt/eval/guardrail string literals inside code files mentioning `prompt`/`guardrail`/`moderator`/`llm` (eliminating FP on AI apps).

### 1.4 Fix Hook Profile Silent No-Op & Subagent Shared-Worktree False Blame
- **Monotonic Non-Downgrade in `ApplyLocalOverrides` + Surgical `local.toml` Update (`internal/config/config.go`, `cmd/loup/cmd_hook.go`):**
  - `LoadHeadConfigCached` already applies `ApplyLocalOverrides`. Enforce monotonic non-downgrade inside `ApplyLocalOverrides`: apply `local.Hooks.Profile` ONLY if committed `cfg.Hooks.Profile == ""` OR `profileRank(local) >= profileRank(cfg)` (`full > standard > minimal`), and set `cfg.Hooks.StopTimeoutMs = max(cfg.Hooks.StopTimeoutMs, clampedLocal)` so `local.toml` can never weaken committed team hook enforcement!
  - When `loup hook install --profile <p>` runs (in `local` scope or when `<cacheDir>/local.toml` exists), surgically update `[hooks].profile` in `<cacheDir>/local.toml` without clobbering sibling keys (`search`, `domains`, `auto_wrap`), so `loup hook install --profile full` works immediately instead of silently no-oping!
- **Fix `HandleSubagentStop` Shared-Worktree Blame (`internal/hooks/lifecycle.go`):**
  - Never use a fragile 30s clock cutoff! Instead, if `ev.SessionID != ""` and `repo != nil`, check whether this subagent session has any `hook-seen-<subagentSessHash>-*` edit markers (written by `PreToolUse` on edits): if the subagent performed **0 edits** in its session (e.g. a read-only research subagent in a shared worktree with pre-existing parent edits), allow immediately without blaming it for parent changes!

### 1.5 Close Security & Stability Gaps
1. **Subcommand Allowlist for `go` & `cargo` Adapters + Add `trivy` Format (`cmd/loup/cmd_ingest.go`):**
   - Add `"trivy": true` to `knownIngestFormats`.
   - Restrict `go` adapter strictly to `go vet` AND add `-vettool`, `-toolexec`, `-exec` (and `=`-prefixed forms) to `bannedAdapterFlags` (blocking arbitrary binary execution via `go vet -vettool=...`).
   - Restrict `cargo` adapter strictly to zero-compilation scanners: **`cargo audit` and `cargo deny` ONLY** (explicitly rejecting `clippy`, `run`, `build`, `test`, `check`, `bench`, `doc` because `cargo clippy` executes untrusted PR `build.rs` and proc-macros!). Add unit tests proving `go run`, `go vet -vettool=...`, `cargo clippy`, and `cargo run` are rejected with `HardBlocker`.
2. **Blob Size Cap in `BatchShowFiles` (`internal/gitrepo/batch.go`):**
   - Cap single-blob allocation in both `BatchShowFiles` and `batchShowFilesLegacy` at `MaxBatchBlobBytes = 8 * 1024 * 1024` (8 MiB). If `size > MaxBatchBlobBytes`, drain `size` bytes via `io.CopyN(io.Discard, br, size)` plus the trailing delimiter byte and skip the oversized blob cleanly without OOM or stream desync!
3. **Symlink Confinement in `indexRepo` (`cmd/loup/main.go`):**
   - Use `os.Lstat` in `indexRepo` worker loop: skip symlinks (`info.Mode()&os.ModeSymlink != 0`) so a malicious symlink in a repo can never read files outside `repo.TopLevel` into `facts.cbor.zst`.
4. **Tampering Check Order in `cmdCheck` (`cmd/loup/cmd_verify.go`):**
   - In `cmdCheck`, resolve diff changes and run `CheckRuleTamperingWithTOML` BEFORE calling `rules.LoadDir(repo.TopLevel)` on working-tree rules (matching `cmd_ci.go`), so broken/tampered working-tree rules cannot mask tampering or crash before the tampering blocker fires.
5. **Fail Closed on Worktree Lease Lock Timeout (`internal/worktree/leases.go`):**
   - In `withLeasesLock`, if `!acquired` after retry loop, return `fmt.Errorf("worktree leases lock busy (%s); retry", lockPath)` instead of executing `fn()` unlocked!
6. **BaseRef-Consistent `DetectProfileAtRef` (`internal/verify/stage.go`, `engine.go`):**
   - Keep `DetectProfile` intact for `cmd/loup/cmd_ops.go` and add `DetectProfileAtRef(ctx, repo, baseRef, repoRoot, files, cfg)` used inside `verify.Run` when `opts.BaseRef != "" && opts.CI`, inspecting BaseRef tree metadata so an untrusted PR cannot flip `ProfileProduct -> ProfilePrototype` by deleting CI/CODEOWNERS files in the same PR.

### 1.6 CI & Release Packaging Hygiene
- **Remove duplicate `.goreleaser.yaml`:** Keep single canonical `.goreleaser.yml` (with `-trimpath`, `loup_v{{ .Version }}_{{ .Os }}_{{ .Arch }}`).
- **Restore Cross-Platform Matrix in `.github/workflows/ci.yml`:** Run `go test` across `ubuntu-latest`, `windows-latest`, and `macos-latest` (`fail-fast: false`), running race detector + dogfooding on Linux and fast static tests + build on Windows/macOS.

---

## 2. Wave 13B — Incremental Scale, Parallel CST Arena & DAG Cleanliness

### 2.1 Incremental Cache & Non-Blocking `Stop`-Hook Flush (`internal/graph/cache.go`, `cmd/loup/main.go`)
- **Non-blocking cache save on `loup hook stop`:** Add `skipCacheWrite` / `indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipSave: true})` for `Stop` hooks so the 150ms `Stop` budget is spent **100% on verification**, never compressing/rewriting `facts.cbor.zst` on the critical path!
- **Delta-Journal Sidecar (`facts-delta.cbor`):** When `dirty` touches `<= 32` files out of `>= 200` cached files, append a self-framing record `(SchemaVersion, LangSpecHash, BaseMtimeNano, Entries)` to `<cacheDir>/facts-delta.cbor` (<1ms!) instead of re-encoding all 5,000 unchanged `FileFacts` into `facts.cbor.zst`. `LoadFactsCacheWithSpec` replays matching delta frames automatically (ignoring any torn tail frame); compaction guards with atomic `facts.lock` (5s stale recovery) and verifies `facts-delta.cbor` `(Size, ModTime)` before unlinking!
- **SCIP Staleness Guard (`internal/graph/scip.go`):** Check optional `.loup/index.scip.sha` first (1 stat/read), and only `os.Stat` files actually referenced inside `docs` from `index.scip` (never walking all 10K repo files!): if a referenced file's mtime is newer than `index.scip`, downgrade that file's SCIP edges from `ConfCompiler` to `ConfAST`! Keep `OverlaySCIPBytes(raw)` backward-compatible.

### 2.2 Parallel Single-Parse CST & Cleaner Package Boundaries
- **Parallel CST Phase in `verify.Run` (`internal/verify/engine.go`, `engine_pipeline.go`):** Split `verify.Run` into Phase 1 (load `baseRawByPath`/`headRawByPath` + invoke parallel `parseChangedCSTs(headRawByPath)` using a bounded `min(4, runtime.NumCPU())` worker pool writing to a pre-allocated slice!) -> Phase 2 (run per-file checks reading pre-parsed `cstByPath[rel]`, removing serial `astcore.ParseCST` from the loop!).
- **Add Standalone `graph.TarjanSCC` (`internal/graph/scc.go`, `internal/verify/callgraph_check.go`):**
  - Keep `internal/layout/scc.go` intact (preserving `dag-layout-zero-internal-deps`!), add standalone `graph.TarjanSCC` in `internal/graph/scc.go` for `internal/verify/callgraph_check.go`, drop the `internal/layout` import from `internal/verify`, and add `"internal/layout/**"` to `dag-layer5-verify-isolation` in `.loup/rules/loup-dag.toml`.
- **Re-Isolate `net/http` (`internal/hooks/hooks.go`):**
  - Replace `*http.Client` in `HandlePre` / `HandlePreWithLookPath` with a `PackageProber func(ctx context.Context, ecosystem, pkg string, privReg verify.PrivateRegistryConfig) bool` callback (defaulting cleanly to `verify.ProbeSinglePackage404WithPrivate` when nil/provided by `cmd/loup`), updating hook tests so `internal/hooks` drops its `net/http` import completely!

---

## 3. Wave 13C — Strict Schema Validation & Multi-Agent Ergonomics

### 3.1 Strict Config & Rule Validation (`internal/config/config.go`, `internal/rules/rules.go`)
- Use `toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()` in `config.Load` and `rules.ParseBytes` (preserving legacy v1 fields on the structs; emitting a custom hint if unknown key is `search`: `[search] belongs in <git-dir>/loup/local.toml, not loup.toml`, and Levenshtein "did you mean ...?" hints for typos). Keep `loadTrustedPolicyConfig` / `LoadHeadConfigCached` forward-tolerant on historical refs; in `cmdCheck`/`cmdCI`, if working-tree `config.Load` fails and `loup.toml` is in the diff, still run tampering check against BaseRef first!
- Preserve explicit empty slices (`sources = []`, `kb_dirs = []`) by unmarshaling into a fresh zero `Config{}` (keeping `[]string` field types unchanged!) and checking `== nil` instead of `len(...) == 0` in `normalizeDefaults`.
- Surface malformed `<cacheDir>/local.toml` in `loup doctor` instead of silently swallowing parse errors.

### 3.2 Multi-Agent MCP Setup & Expanded AutoWrap (`internal/setup/skill.go`, `internal/hooks/autowrap_jit.go`)
- **Add `InstallMCPConfigs(repoRoot string, dryRun bool) ([]string, error)`** (keeping `InstallMCPConfig` backward-compatible!) configuring Loup's 6-tool read-only MCP server across ALL detected agent configs:
  - Claude Code: `.mcp.json` (`mcpServers.loup`)
  - Cursor: `.cursor/mcp.json` (`mcpServers.loup`) when `.cursor/` exists
  - OpenCode: `opencode.json` (`mcp.loup`) when `.opencode/` or `opencode.json` exists
  - Codex CLI: `.codex/config.toml` (`[mcp_servers.loup]`) via surgical text-section append/strip (never full TOML round-trip, preserving user comments!) when `.codex/` exists
- `UninstallSkillAndMCP` surgically removes ONLY Loup's entry from each present file.
- **Extend `AutoWrapCommandWithRepo` (`internal/hooks/autowrap_jit.go`):** Support `codex` and `cursor` command rewriting in addition to `claude` and `opencode`.

---

## 4. Wave 13D — Four High-Leverage AI Coding Guardrails & Expanded AutoFix

### 4.1 Wrap-Level Test-Thrash Loop Breaker (`internal/digest/thrash.go`, `cmd/loup/cmd_wrap.go`)
- Track the last failing command's normalized `(CmdClass, PrimaryFailureSignature)` in `<cacheDir>/wrap-thrash-<branchHash>.json` (atomic, zero external deps).
- When `loup wrap -- <cmd>` fails **3 consecutive times** with the **exact same primary failure signature**, append a 2-line diagnostic pivot to the Repair Brief:
  `[LOOP BREAKER] Same failure repeated 3x consecutively. Stop repeating minor edits; inspect the failing caller/contract with 'loup ctx --diff' or ask the user before retrying.`
- Resets automatically on first PASS or different failure signature. Records `LoopBreaks: 1` in `runs.jsonl`.

### 4.2 Missing Authz Middleware Detector (`internal/verify/authz_route.go`)
- Deterministic, zero-LLM cross-route consistency check on newly added HTTP routes (`astcore/routes_framework.go`):
  - **Router/class-level exemption:** Skip any file/router containing router-level or class-level auth middleware (`router.Use(...auth...)`, `app.use(...auth...)`, `APIRouter(dependencies=...)`, `@bp.before_request`, class-level `@UseGuards` / `@PreAuthorize` / `[Authorize]`).
  - When a PR adds a new route inside a file that already defines **`>= 3`** existing routes, and **`>= 80%`** of sibling routes apply a recognized auth/permission middleware/decorator (`requireAuth`, `authMiddleware`, `authenticate`, `jwt`, `guard`, `protect`, `@login_required`, `@Depends(get_current_user)`, `@PreAuthorize`, `[Authorize]`, `WithAuth`), AND a multi-line window (6 lines before / 6 lines after the new route) contains **none** of those tokens AND the route is NOT a public path (`/health`, `/healthz`, `/ready`, `/ping`, `/status`, `/version`, `/metrics`, `/login`, `/signin`, `/signup`, `/register`, `/logout`, `/auth/`, `/forgot-password`, `/reset-password`, `/verify`, `/invite`, `/webhook`, `/public`, `/static`, `/callback`, `/oauth`, `/docs`, `/openapi`):
  - Emit `ROUTE_MISSING_AUTHZ_MIDDLEWARE` (`category = "agent-sec"`, `Severity = SevAdvisory`, `AdvisoryOnly: true`, `FixHint` citing the exact middleware token used by sibling routes).

### 4.3 Full-Stack Route Contract Drift (`internal/verify/fullstack_route.go`)
- When a PR deletes or renames a backend HTTP route (`deletedRoutes` in `verify.Run`):
  - Subtract ALL surviving routes present in unchanged `opts.RepoFiles` (never false-positive on moved/duplicated routes!).
  - Require `>= 2` literal path segments OR `/api/` prefix (skipping 1-segment or bare `/:param` sub-router paths).
  - Skip on `StageLocal` (Stop hook) to protect `<150ms` budget; cap frontend scan at 400 files. In `--ci` (`opts.HeadRef != ""`), read frontend files via `BatchShowFiles(ctx, ...)` (strictly HeadRef snapshot, never working tree!).
  - Match string-literal client calls (`fetch("/api/...")`, `axios.get(...)`, `api.post(...)`, `useSWR(...)`) outside comments, non-local `https?://` URLs, and test/story/mock files (`isSlopTestOrFixture`).
  - Emit `FRONTEND_BROKEN_API_ROUTE` (`category = "prod-integrity"`, `Severity = SevBlocker` on `StagePR+`, `Advisory` on `StageDraftPR`, citing exact frontend `file:line` caller and deleted backend route).

### 4.4 Expanded Deterministic `--fix` + Opt-In MCP `loup_verify` Auto-Fix (`internal/verify/engine_pipeline.go`, `slop_design_drift.go`, `cmd/loup/cmd_mcp_tools.go`)
- Attach safe, strictly verified `Fix *model.TextEdit`:
  - `UI_TRANSITION_ALL`: replaces `transition-all` -> `transition-colors` **ONLY** when the element/line does NOT also contain `translate-`, `scale-`, `rotate-`, `opacity-`, `max-h-`, `w-`, or `h-`.
  - `FOCUS_OUTLINE_REMOVED`: appends ` focus-visible:ring-2 focus-visible:ring-ring` right after `outline-none` **ONLY** inside quoted class strings in `.tsx`/`.jsx`/`.vue`/`.svelte`/`.html`/`.astro` (NEVER `.css`/`.scss` and NEVER `outline: none;`).
  - `RAW_COLOR_BYPASS`: attached directly inside `CheckDesignTokenDrift` **ONLY** for Tailwind arbitrary utilities `(bg|text|border|ring|fill|stroke|from|via|to)-\[(#...)\]` when Redmean RGB distance `sqrt(d) <= 25`, preserving the **source utility prefix** (`<srcPrefix>-<tokenSlug>`, e.g., `bg-[#0f172a]` -> `bg-foreground`, NEVER `text-foreground`!).
  - `COPY_PROSE_TIMES_SIGN`: keep `FixHint` only (no blind prose autofix).
- Upgrade MCP `loup_verify` (`cmd/loup/cmd_mcp.go`, `cmd/loup/cmd_mcp_tools.go`):
  - Return compact structured `AgentFixPacket` JSON (stripping raw `Fix` byte-offset structs, keeping `has_autofix: bool`, capping `Items` at 20 to stay well within `mcpMaxOutputBytes`).
  - Gate `auto_fix: boolean` strictly behind an explicit opt-in server flag `loup mcp --allow-autofix` (default `false`!). When disabled, omit `auto_fix` from `inputSchema` (keeping `readOnlyHint: true` truthful) and refuse `auto_fix: true` with `isError: true`. When enabled, set `readOnlyHint: false`, hard-lock `FixTests: false`, `FixExternal: false`, `headRef == ""`, `AllowedFiles` scoped to `changes`, invalidate `mcpSessionCache`, and re-run `verify.Run` post-fix.

---

## 5. Wave 13E — P2 Polish, Compaction Continuity & Single-Pass Action

1. **Rich Compaction Continuity — DAG-Clean (`cmd/loup/cmd_hook.go`, `internal/hooks/lifecycle.go`):**
   - Preserve `dag-hooks-isolation` (`internal/hooks` MUST NOT import `internal/analytics` or `internal/digest`!): read the last failing `wrap-thrash` signature and latest failed `runs.jsonl` blockers in Layer 8 (`cmd/loup/cmd_hook.go`) and pass `hooks.PreCompactHints{LastWrapFailure string, LastCheckBlockers []string}` into `hooks.HandlePreCompactWithHints` (keeping `HandlePreCompact` backward-compatible!), capping restored snapshot at `<= 1400 chars (~350 tok)`.
2. **Batch Ollama `/api/embed` & Cache Pruning (`internal/docindex/embeddings.go`):**
   - Send up to 24 uncached file summaries in **ONE** batched `/api/embed` HTTP request (`{"model": ..., "input": [...]}`) instead of 24 serial HTTP round-trips (falling back cleanly to `/api/embeddings` on HTTP 404). Prune dead `ContentHash` vectors not in `idx.Docs` before saving `embeddings.cbor.zst`.
3. **Fix `CODEOWNERS` Parsing (`internal/gitrepo/codeowners.go`):**
   - Strip inline `# comments` before splitting owners, ignore GitLab `[Section]` headers, and support directory patterns without trailing `/` (`docs @docs-team` matching `docs/guide.md`).
4. **Opt-In Mermaid ELK (`internal/view/view.go`):**
   - Make `config: layout: elk` frontmatter opt-in (`Options.UseELK` / `--mermaid-elk`, default `false`) so GitHub Enterprise, Obsidian, and standard Mermaid viewers render `>=12`-node diffs reliably out of the box!
5. **Single-Pass `action/action.yml` Outputs (`cmd/loup/cmd_ci_artifacts.go`, `cmd/loup/cmd_ci.go`, `action/action.yml`):**
   - Extract CI artifact helpers into new `cmd/loup/cmd_ci_artifacts.go` (keeping `cmd_ci.go` cleanly `< 750 LOC` — NEVER breaching 800 LOC!), add `--changed-tests-out <path>` and `--map-out <path>` to `loup ci`, and update `action/action.yml` to run **1** `loup ci` pass instead of 3 separate `loup` invocations!
6. **File Lock on `runs.jsonl` Compaction (`internal/analytics/runs.go`):**
   - Guard `compactRunsJSONL` with an atomic lockfile (`runs.lock`, 5s stale recovery) so concurrent worktrees/hooks never drop telemetry lines during compaction.

---

## 6. Verification & Acceptance Criteria (Spec 13)
1. `go vet -tags gotreesitter_no_copyleft ./...` = 0 errors; `go test -tags gotreesitter_no_copyleft -count=1 -p 4 ./...` = 100% PASS across all packages + eval suites; `CGO_ENABLED=0` static build succeeds.
2. `loup doctor` reports **0** oversized files (`>800 LOC`), `loup rule test` passes all DAG rules (including new `internal/verify` -> `internal/layout` ban!).
3. Regression tests lock EVERY P0 fix:
   - `profit(x)` untouched by `buildRemoveTestOnlyEdit`; multi-rune invisible strip removes all runes.
   - Monorepo with 80 `apps/a/*.css` + `src/styles/globals.css` + `DESIGN.md` still discovers `DESIGN.md` & `globals.css`.
   - Multi-line Prettier JSX `<button\n className="outline-none\n focus-visible:ring-2"\n>` yields 0 `FOCUS_OUTLINE_REMOVED`.
   - `go run` and `cargo run` adapters blocked as `HardBlocker`; `trivy` format accepted in `--ingest`.
   - `BatchShowFiles` skips >8 MiB blob cleanly without OOM or desyncing subsequent specs.
   - `withLeasesLock` returns error on timeout without running `fn()`.
   - Unknown key in `loup.toml` / `.loup/rules/*.toml` fails with "did you mean" hint.
   - `ROUTE_MISSING_AUTHZ_MIDDLEWARE`, `FRONTEND_BROKEN_API_ROUTE`, wrap 3-strike thrash breaker, batched Ollama embed, and `CODEOWNERS` inline comments all covered by deterministic unit tests.

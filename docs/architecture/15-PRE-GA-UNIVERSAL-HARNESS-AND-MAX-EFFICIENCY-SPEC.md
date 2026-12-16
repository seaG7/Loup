# Spec 15: Pre-GA Release Readiness, Universal Agent Harness & Maximum CLI-First AI Efficiency

**Status:** Draft for Skeptical Red-Team Review  
**Scope:** Close every remaining Pre-GA release blocker, monorepo/polyglot embedding gap, universal multi-agent harness surface (Claude, Codex, Cursor, OpenCode, Gemini CLI, Google Antigravity, Windsurf, Grok Build + open `.agents/skills` for Kimi/DeepSeek/Aider/Cline/Roo), and highest-ROI CLI-first AI efficiency upgrades — while keeping **0 MCP overhead by default**, **0 new top-level CLI commands**, **0 daemons**, **$0 LLM**, **0 files > 800 LOC**, and **strict 8-layer DAG compliance**.

---

## Core Design Principles & Anti-Regression Decisions

1. **Pure CLI-First, Zero-MCP-By-Default:**
   - Default `loup init` writes **0 MCP configs** and imposes **0 MCP schema tokens** on any model.
   - `loup mcp` remains strictly opt-in (`--mcp`) for shell-restricted IDE sandboxes. When enabled in default read-only mode, `loup_memory` strips its 5 write-only properties and sets `readOnlyHint: true`.
2. **Zero Command Proliferation (No New Top-Level Verbs):**
   - Adding more top-level commands increases LLM tool-selection entropy (IFScale).
   - Instead of creating a new `loup symbol` top-level command, surgical symbol body reading, batch multi-symbol reading, `--refs`, and `--trace` are folded directly into **`loup ctx`**:
     - `loup ctx pkg/auth.go#Verify` → exact AST symbol body + file imports (paginated via `--offset` / `--max-lines`).
     - `loup ctx pkg/auth.go#Verify pkg/api.go#Login` → batch multi-symbol read in one command.
     - `loup ctx --refs pkg/auth.go#Verify` / `loup ctx --trace pkg/auth.go#Verify` → callers / 2-hop call graph.
   - Agent Skill (`SKILL.md`, `<= 220 tok`) stays strictly at **4 verbs** (`ctx`, `test`, `wrap`, `check`)!
3. **Universal Multi-Agent Harness (Not Locked to 4 Clients):**
   - Native hook + protocol adapters for **8 harnesses**: `claude`, `codex`, `cursor`, `opencode`, `gemini` (Gemini CLI), `antigravity` (Google Antigravity `agy` / IDE), `windsurf` (Cascade), and `grok` (Grok Build).
   - Open Agent Skills standard (`.agents/skills/loup/SKILL.md`, progressive disclosure = ~25 startup tokens) + universal `git` hooks (`loup hook git-install`) cover **Kimi Code CLI, DeepSeek CLI, Aider, Cline, Roo Code, Kilo, Goose, Amp** automatically with zero per-model bloat.
4. **800-LOC Pre-Edit Budget Guard:**
   - Before adding code to tight files (`internal/hooks/install.go`, `cmd/loup/cmd_docs.go`, `cmd/loup/cmd_mcp_tools.go`, `internal/verify/slop_code.go`), extract cohesive helper files (`internal/hooks/install_universal.go`, `cmd/loup/cmd_ctx_symbol.go`, `cmd/loup/cmd_docs_audit.go`) so every source file remains comfortably `< 720 LOC`.

---

## Wave 15A — All Release Blockers & Zero-FP Fixes

### 15A.1 Absolute `loup` Binary Path Resolution for GUI IDEs (macOS / Linux / Windows)
- **Root Cause:** `scripts/install.sh` installs to `~/.local/bin/loup`, which macOS `launchd` GUI apps (Cursor, VS Code, Antigravity IDE, Windsurf, Claude Desktop) omit from `PATH`. Bare `"loup"` hooks fail silently and MCP servers fail to spawn.
- **Fix (`internal/hooks/install.go`, `internal/hooks/autowrap.go`, `internal/setup/skill.go`):**
  - Add `ResolveHookBinary(scope string) string`:
    - For `scope == "repo"` (team-committed files): keep portable `"loup"` so CI/teammates' machines never receive developer-specific paths (`HARDCODED_HOME_PATH` compliant!).
    - For `scope == "local"` or `scope == "global"` (machine-local/git-excluded files): resolve `os.Executable()` (fallback `exec.LookPath("loup")`, fallback `"loup"`), quoting paths with spaces cleanly. Never emit temporary `go test` binary paths (`*.test`, `*.test.exe`, or paths inside `os.TempDir()` — fall back to `"loup"` in tests!).
  - Update `isExactLoupHookCmd` (`internal/hooks/install.go`) so `filepath.Base(firstToken)` matching `loup` or `loup.exe` (both bare and absolute/quoted paths) is recognized cleanly for idempotent install & surgical uninstall.
  - In `internal/hooks/autowrap.go`: accept `loupBin` resolved from `lookPath("loup")` OR `os.Executable()` fallback (skipping `*.test*` / temp executables) so GUI IDE shells without `~/.local/bin` on PATH still auto-wrap safely!

### 15A.2 Fix `loup docs audit --migrate` Frontmatter + Edge Cases
- **Root Cause:** `internal/docs/migrate.go:190` writes `kind: domain` + `scope: ["..."]`, which `internal/docindex/kb.go:24-43` silently ignores!
- **Fix (`internal/docs/migrate.go`, `internal/docindex/kb.go`):**
  - Emit canonical KB frontmatter matching `docindex.kbFrontmatter`:
    ```yaml
    ---
    id: <dom>-notes
    title: <Heading>
    status: active
    applies_to:
      paths:
        - "<scopeGlob>"
    ---
    ```
  - Merge ALL unique inferred `scopeGlob`s across multiple sections targeting the same `docs/kb/<dom>.md` (not just `secs[0]`).
  - Also accept `scope:` as a backwards-compatible alias in `internal/docindex/kb.go` (when `applies_to.paths` is empty) so hand-authored notes using `scope:` work too.
  - Deduplicate `## On-Demand Domain Notes` heading if already present in `AGENTS.md`/`CLAUDE.md` (append pointer bullets to existing section instead of duplicating the H2 heading).
  - Match redundant prose by line range (`startLine <= hit.StartLine && hit.StartLine <= endLine`) so redundant H3 sub-sections inside an H2 are caught cleanly, and track `~~~` / 4-backtick fences in `splitRawH2Sections`.
  - Add E2E test validating migrated files round-trip through `docindex.ParseKBNote` with `ExplicitApplies == true` AND match in `PreToolUse` JIT!

### 15A.3 True Zero-Write `loup docs audit` (`0 bytes written`, `< 200 ms`)
- **Root Cause:** `cmd/loup/cmd_docs.go:94` calls `indexRepo` (`SkipSave: false`), writing `.git/loup/facts.cbor.zst`, `jit-index.json`, and `design-profile-*.json` inside git repos.
- **Fix (`cmd/loup/cmd_docs.go` -> `cmd/loup/cmd_docs_audit.go`):**
  - Inside `loup docs audit`, load existing cached `facts.cbor.zst` read-only if present (zero writes!) OR build a lightweight file-existence + fast-AST graph with `indexOpts{SkipSave: true}` ONLY when the audited root prompt files actually contain qualified `pkg.Symbol` backtick references! If no root prompt files exist or none contain qualified symbols, skip AST indexing completely (`< 15 ms`, **guaranteed 0 bytes written**!).
  - Verify via test that `.git/loup/` is NOT created or modified by `loup docs audit`.

### 15A.4 Eliminate Vanilla Next.js / React Design-Drift False Positives
- **Root Cause:** `npx create-next-app` generates `:root { --background: #ffffff; --foreground: #171717; }`. `internal/design/design.go:30-35,195` marks `HasSemanticTokens = true` on just `--background` + `--foreground`, firing Design Capsule + `SPECTRAL_TAILWIND_BYPASS` on repos with no design system.
- **Fix (`internal/design/design.go`):**
  - Require a real semantic token system before setting `HasSemanticTokens = true`:
    - Either `StrictTailwindV4` (`@theme` color tokens >= 2), OR `tailwind.config.*` semantic colors >= 2, OR `DesignSystemPath != ""` (`DESIGN.md`), OR `len(cssColorTokens) >= 3` **including at least 1 brand/surface/accent token** (`primary`, `secondary`, `accent`, `surface`, `card`, `muted`, `destructive`, `ring`, `brand`, `ink`, `canvas`, `border`).
    - Bare `--background` + `--foreground` alone MUST yield `HasSemanticTokens = false` (0 tokens injected, 0 design-drift FPs on vanilla Next.js/Vite starters!).

### 15A.5 Fix Cursor `auto_wrap` & Safe Claude Auto-Wrap Ergonomics
- **Cursor (`internal/hooks/install.go`, `internal/hooks/autowrap.go`):**
  - Add shell tool matchers (`Shell|Bash|Terminal`) alongside edit matchers (`Write|Edit|MultiEdit|StrReplace|Delete`) on Cursor `preToolUse` (keeping `beforeShellExecution` as security-block-only fallback with no rewrite). Now Cursor actually executes `updated_input` auto-wrap!
- **Claude Code (`cmd/loup/cmd_init.go`, `internal/config/config.go`):**
  - Keep security boundary intact: `auto_wrap_allow` MUST remain forbidden in `local.toml` (only trusted in committed `loup.toml` or explicit CLI opt-in on `--team`).
  - When `loup init --auto-wrap` runs with `--team`, set BOTH `auto_wrap = true` AND `auto_wrap_allow = true` in the generated committed `loup.toml` (explicit user opt-in, zero per-command approval modals!).
  - When `loup init --auto-wrap` runs in `--local` mode on a repo with Claude Code, print an explicit 1-line note explaining that Claude Code prompts unless `auto_wrap_allow = true` is committed in `loup.toml`, while Codex/OpenCode/Cursor/Antigravity/Gemini auto-wrap cleanly.

### 15A.6 Fix Shallow Clone `push` CI, `filter: blob:none`, `install.ps1` PATH, Clean Local Uninstall & Mojibake
- **Shallow clone on `push` (`cmd/loup/main.go`):** before falling back to `diffBase = gitEmptyTree` in CI mode, check `if repo.IsShallow(ctx)` → fail closed with Exit 3 and exact YAML fix (`fetch-depth: 0`) instead of diffing the entire repo as newly added! Locally on shallow clone falling back to `HEAD`, print a 1-line stderr warning.
- **Generated CI workflow (`internal/setup/init.go`):** remove `filter: blob:none` from `actions/checkout@v4` (keep `fetch-depth: 0` so `git cat-file --batch` / `LOUP_OFFLINE=1` never trigger lazy network blob fetches!).
- **Windows `scripts/install.ps1:50`:** replace `$env:Path` with `[Environment]::GetEnvironmentVariable('Path', 'User')` so User PATH is never polluted with Machine PATH.
- **Clean local uninstall (`internal/hooks/install.go`, `internal/setup/init.go`):**
  - In `stripLoupHooksJSON`, if the remaining JSON object has no other keys (or only `"version": 1` / empty `"hooks": {}`), **delete the file** (and remove empty parent dirs created exclusively by Loup) before `clearLocalHookExcludes` so `git status` is 100% clean!
  - Clean `facts-delta.cbor`, `facts.lock`, `session-state.jsonl`, `wrap-thrash-*.json` during `loup init --uninstall --purge`.
- **Fix invalid TOML in `adapterHintSnippet` (`cmd/loup/cmd_init.go:490-502`):** render valid multi-line TOML (`[[adapters]]\nname = "..."\n...`), sort `top hubs` descending by fan-in, and replace mojibake `вЂ”` with `—` in `cmd/loup/cmd_ops.go`.
- **Untrack legacy `REPO_MAP.md` under `.loup/context/`:** remove stale tracked generated artifact from Loup's own repo (keeping `output_mode = "ephemeral"` honest!).

---

## Wave 15B — Universal Monorepo, Polyglot Resolver & Hot-Path Performance

### 15B.1 Monorepo-Aware `loup test` & `loup changed --tests`
- **`internal/graph/tests_pair.go`:**
  - Add `Dir string` (repo-relative working directory, `""` = repo root) to `TestCommand`.
  - Group discovered test files by **nearest ancestor package manifest**:
    - **Go:** nearest `go.mod` dir (if not root and no root `go.work`, set `Dir` to that module dir and strip module prefix from package paths!).
    - **JS/TS:** nearest `package.json` dir; detect `bun` (`bun.lock`/`bun.lockb` or `"bun"` script), `vitest` (`vitest` in `package.json` or `vitest.config.*`), `jest`, or `node --test`, respecting package manager (`pnpm exec`, `yarn`, `bun test`, `npx --no-install` fallback).
    - **Python:** nearest `pyproject.toml` / `setup.cfg` dir; detect `uv.lock` (`uv run pytest`), `poetry.lock` (`poetry run pytest`), else `pytest`.
    - **Rust:** nearest `Cargo.toml` crate name (`cargo test -p <crate>` for unit tests, plus `--test <stem>` for integration tests).
    - **JVM:** detect `./mvnw` / `mvnw.cmd` in addition to `./gradlew` / `gradlew.bat`.
    - **PHP:** detect `vendor/bin/phpunit.bat` on Windows.
- **`cmd/loup/cmd_test_runner.go`:**
  - Set `cmd.Dir = filepath.Join(repo.TopLevel, filepath.FromSlash(spec.Dir))` when `spec.Dir != ""`.
  - **Security Fix:** verify `spec.UsesLocalWrapper` against **`BaseRef`** (not `HEAD`!) via `git diff <BaseRef> -- <wrapperRel>` AND clean working tree, so a PR committing a malicious `./gradlew` cannot execute under `loup test --base origin/main` without `--allow-wrappers`!
  - Replace unbounded `bytes.Buffer` with bounded `headTailBuffer` (reused from `cmd_wrap.go`) + 10s heartbeat + process-tree termination on cancel (`runCommandWithTreeKill` / `cmd.WaitDelay`).

### 15B.2 Monorepo Manifests, Polyglot Import Resolver, `doctor` & `design`
- **`internal/graph/manifests.go`:**
  - Fix pnpm/npm workspace glob `packages/**` (walk subdirectories cleanly instead of `TrimSuffix("/**")`).
  - Raise `walkManifestDirs` depth limit from `4` to `6`, raise Python source-root cap from `24` to `64`.
  - Read Nx root `tsconfig.base.json` alongside `tsconfig.json`; preserve per-package `subBaseURL` scoped to each package root; parse `go.mod` local `replace` directives (`replace old => ./local/path`).
- **`internal/graph/resolver.go`:**
  - TS/JS: add `.mjs`, `.cjs`, `.cts`, `/index.mts`, `/index.mjs`, `/index.cjs`; sort `ws.exports` keys before wildcard iteration for **100% deterministic graph edges**.
  - Rust: parse braced group imports `use crate::{auth, billing::Invoice}` into individual resolved targets (`crate::auth`, `crate::billing::Invoice`) instead of truncating to empty!
  - Python: for `from pkg import Sym`, prefer `pkg/__init__.py` (or `pkg/sym.py`) over linking every file in `pkg/`.
  - Java/Kotlin: handle trailing `.*` wildcard imports by matching files under package prefix (`byDir`).
  - PHP: parse `composer.json` PSR-4 `autoload` / `autoload-dev` mappings.
- **`internal/setup/doctor.go` & `internal/setup/init.go`:**
  - Check lockfiles and `tsconfig.json` in detected workspace sub-packages as well as repo root (zero false `GAP: No dependency lockfile found` in monorepos!).
  - Discover monorepo subdirs from `pnpm-workspace.yaml`, `package.json#workspaces`, `go.work`, `Cargo.toml#[workspace]` in addition to common subdir names (`apps`, `services`, `packages`, `web`, `api`, `server`, `client`).
- **`internal/design/design.go`:**
  - Discover UI primitives at any workspace depth matching `*/components/ui/` or `*/src/components/ui/` (catches `apps/web/src/components/ui/`!).
- **`internal/gitrepo/gitrepo.go`:**
  - Exclude gitlinks (`160000` submodules) and symlinks (`120000`) from `ListWorkingFiles` (matching `ListBlobOIDs` and `parseRawDiffZ`).

### 15B.3 Eliminate Remaining Hot-Path Git Forks & Security/Secret Drift
- **Warm MCP (`cmd/loup/cmd_mcp.go`):** replace `HeadSHA` + `openRepoAndConfig` git forks with pure-Go `gitrepo.OpenFast` + `stat(.git/index)` mtime/size short-circuit before spawning `git status`, cutting warm MCP tool latency by ~50–100ms on Windows!
- **Hook hot paths (`cmd/loup/cmd_hook.go`, `internal/hooks/hooks.go`, `internal/hooks/worktree_guard.go`, `internal/hooks/blob_cache.go`):**
  - Read current branch from `gitrepo.OpenFast` pure-Go `.git/HEAD` instead of spawning `repo.CurrentBranch` in `PreToolUse` telemetry.
  - Reuse `ev.HeadSHA` in `HandleStopWithKB` (skip redundant `repo.HeadSHA` fork!).
  - In `Stop` hook (`cmd_hook.go:177`): if `facts.cbor.zst` does not exist yet and cold index finished with `> 40ms` remaining in budget, save `facts.cbor.zst` so subsequent `Stop` calls run warm (`< 150ms`) instead of paying cold parse repeatedly!
  - Fix Linux case-sensitivity bug in `worktree_guard.go:171` (use `sameWorktreeDir` instead of unconditional `strings.EqualFold`) and cap `worktree_guard` sync git timeout at `150ms` inside `PreToolUse`.
  - Reuse shared `sync.Pool` for `zstd.Decoder` / `zstd.Encoder` in `blob_cache.go`.
- **Align `IsSecretBearingCommand` (`internal/digest/compact_stream.go`):** add `kubectl` `sec`/`cm`/`configmap`/`pods,secrets`/`--raw` parity with `autowrap.go` so sensitive kubectl output is NEVER saved to `.git/loup/wrap-logs/*.zst`.
- **Shared worktree analytics (`cmd/loup/cmd_mcp_tools.go`, `cmd/loup/cmd_docs.go`):** route all `runs.jsonl` writes to `sharedRunsDir(repo)` (git-common-dir), eliminating worktree telemetry split-brain.
- **Baseline capture for messy legacy repos (`cmd/loup/cmd_ci.go`, `internal/verify/baseline.go`):** add `--repo` flag to `loup baseline capture` (captures repo-wide existing advisories & custom-rule hits into `.loup/baseline.json`) and allow baseline matching on advisories when `SevAdvisory` findings exist.

---

## Wave 15C — Universal 8-Harness Support & Maximum CLI-First AI Efficiency

### 15C.1 Universal Multi-Agent Harness Support (`gemini`, `antigravity`, `windsurf`, `grok` + open `.agents/skills`)
- Extract `internal/hooks/install_universal.go` (keeps `install.go` well under 700 LOC!):
  1. **`gemini` (Gemini CLI):**
     - Local/Repo: `.gemini/settings.json`; Global: `~/.gemini/settings.json`.
     - Events: `BeforeTool` (`matcher: "write_file|replace|run_shell_command"`), `AfterTool` (standard/full), `PreCompress` (default!), `SessionStart` (default!).
     - Output dialect (`FormatAgentOutput("gemini", ...)`): exit `0` + strict stdout JSON (`{"decision":"deny","reason":"..."}` on block, `{"decision":"allow","hookSpecificOutput":{"additionalContext":"..."}}` on JIT, `{"decision":"allow"}` on clean pass).
  2. **`antigravity` (`agy` / Google Antigravity IDE & CLI):**
     - Local/Repo: `.agents/hooks.json`; Global: `~/.gemini/config/hooks.json`.
     - Top-level named hook key `"loup"` with strict protojson camelCase:
       - `PreToolUse` (grouped with `matcher: "run_command|write_file|edit_file|replace_file_content|multi_replace_file_content"`).
       - `Stop` (FLAT array — NO `matcher` or inner `hooks` wrapper!).
       - `SessionStart` (FLAT array, default-on for compaction/session restore!).
     - Input parsing (`ParseEvent` in `hooks.go`): extract `toolCall.name`, `toolCall.args` (`CommandLine`, `Path`, `TargetFile`, `AbsolutePath`), `conversationId`, `continuationActive` (honored as loop guard alongside `StopHookActive`!).
     - Output dialect (`FormatAgentOutput("antigravity", ...)`):
       - `pre` block: exit `0` + `{"decision":"deny","reason":"..."}`.
       - `pre` auto-wrap: exit `0` + `{"decision":"ask"|"allow","overwrite":{"CommandLine":"..."}}`.
       - `pre` allow: exit `0` + `{}` (never emit unknown keys that break strict protojson!).
       - `stop` block: exit `0` + `{"decision":"continue","reason":"..."}` (strictly skipped when `continuationActive == true`!).
       - `stop` clean: exit `0` + `{}`.
  3. **`windsurf` (Windsurf Cascade):**
     - Local/Repo: `.windsurf/hooks.json`; Global: `~/.codeium/windsurf/hooks.json`.
     - Events: `pre_write_code`, `pre_run_command` (plus `post_write_code` on standard/full), `"show_output": true`.
     - Output dialect: exit `2` + `stderr` on block, exit `0` on allow.
  4. **`grok` (Grok Build):**
     - Local/Repo: `.grok/hooks/loup.json`; Global: `~/.grok/hooks/loup.json`.
     - Events: PascalCase `hooks: { PreToolUse, PostToolUse, Stop }`.
     - Output dialect: standard exit `2` + `stderr` on block, exit `0` on allow.
  5. **Detection (`DetectAgentDirs` & `DetectGlobalAgents` in `internal/setup/doctor.go` & `local_init.go`):**
     - Detect `.gemini`, `.agents`, `.windsurf`, `.grok` locally, and `~/.gemini`, `~/.gemini/antigravity-cli`, `~/.codeium/windsurf`, `~/.grok`, plus `gemini`, `agy`, `windsurf`, `grok`, `kimi`, `aider` on `PATH`!
     - `loup init --skill` writes `.agents/skills/loup/SKILL.md` (read natively by Antigravity, Codex, OpenCode, Gemini CLI, Kimi Code CLI, Grok Build, Amp, Goose) AND `.claude/skills/loup/SKILL.md` (when `.claude` detected) AND `.cursor/rules/loup.mdc` (when `.cursor` detected).

### 15C.2 Fold Surgical & Batch Symbol Reading into `loup ctx` (Zero New Top-Level Commands!)
- Extract shared symbol-navigation engine into `cmd/loup/cmd_ctx_symbol.go` (reused by both CLI `loup ctx` AND opt-in MCP `loup_symbol`!):
  - **`loup ctx <file>#<Symbol> [<file2>#<Symbol2> ...]`**: detects `#` symbol targets automatically! For each target (up to 6 in a single batch call!), outputs:
    - File imports (compact 1-line summary) + exact AST symbol body with line numbers (default cap 250 lines, `--offset N` / `--max-lines M` pagination).
    - Records honest token savings (`rawFileBytes - outputBytes`) in shared `runs.jsonl`!
  - **`loup ctx --refs <file>#<Symbol>`**: lists all symbol-resolved 1-hop callers & references without full-file grep.
  - **`loup ctx --trace <file>#<Symbol> [--depth 2]`**: traces call chain.
  - **MCP `loup_symbol(mode="read")`** also accepts `targets: ["file1#Sym1", "file2#Sym2"]` for batch reads, and `loup_memory` strips write-only fields when `!allowMemoryWrite` (saving ~120 schema tokens/turn when opt-in MCP is used).

### 15C.3 Default-On Enriched Compaction Protection + Strike-1 Brief + `Stop` `FixHint`
- **Promote `PreCompact` + `SessionStart(compact)` to `minimal` (default) hook profile** (`internal/hooks/install.go`, `cmd/loup/cmd_hook.go`): 0ms overhead on normal tool calls, fires ONLY when an agent compacts context!
- **Enrich `HandlePreCompactWithHints` (`internal/hooks/lifecycle.go`):**
  1. Filter memories/invariants **scoped to current dirty files** (instead of 6 arbitrary HEAD memories).
  2. Include recent ephemeral handoff entries from `<cacheDir>/session-state.jsonl` (max 3).
  3. Include last failing wrap signature + file:line (`digest.ReadLastWrapThrash`).
- **Strike-1 Mini-Brief (`cmd/loup/cmd_wrap_pivot.go`, `cmd/loup/cmd_wrap.go`, `cmd/loup/cmd_test_runner.go`):**
  - On Strike 1 failure, append a ultra-compact `<= 100 tok` `[CONTEXT]` line if `jit-index.json` has direct callers or matching memory for the failing file (full `[PIVOT BRIEF]` still fires on Strike 3).
- **Add `FixHint` to `Stop` hook blockers (`internal/hooks/hooks.go:684`):** include concise `FixHint` next to each blocker so the agent fixes in 1 turn instead of guessing.
- **Anti-Bloat Trims (Evidence-Backed):**
  - Replace unconditional `CLAUDE.md`/`AGENTS.md` pointer in `internal/setup/init.go:351` with conditional 1-liner (`"For multi-file refactors or unfamiliar modules (skip on trivial edits): use loup ctx / loup check."`), and skip writing it entirely when `--skill` is installed.
  - Demote `NARRATING_COMMENT_SLOP` and `TRIVIAL_PASSTHROUGH_WRAPPER` (`internal/verify/slop_code.go`) behind `cfg.Verify.Profile == "platform"` or `packs = ["code-slop-strict"]` (zero noise in default `prototype`/`product` mode!).
  - In `internal/docs/ctx.go`, when `BudgetTokens <= 1000` (`--task`), render target `[File]` skeletons BEFORE `[Subsystem Cluster]` and `[Reusable Helpers]` so agents immediately see exact signatures & line numbers.
  - Update `loup wt new` (`cmd/loup/cmd_wt.go`) to copy untracked local hook files (`.claude/settings.local.json`, etc.) into the new worktree if present.

---

## Wave 15D — Release Pipeline, Packaging, E2E & Eval Coverage

### 15D.1 Production Release Pipeline & Binary Hygiene
- **`cmd/loup/main.go`:** resolve `version` via `debug.ReadBuildInfo()` when built via `go install ...@vX.Y.Z` (while still honoring `-ldflags="-X main.version=..."`).
- **`.github/workflows/release.yml`:**
  - Add mandatory `test` job (`go vet` + `go test -tags gotreesitter_no_copyleft ./...`) BEFORE `release` job!
  - Add `id-token: write` + `attestations: write` and `actions/attest-build-provenance@v2` for verifiable SLSA build provenance on release archives + `checksums.txt`.
  - Keep `.goreleaser.yml` clean: remove network-touching `go mod tidy` from `before.hooks`; add clean `brews` / `scoop` manifest generation sections (commented/gated on tap token or ready for tap repo) and SBOM (`sboms: [{ artifacts: archive }]`).
- **`action/action.yml`:**
  - Add unsupported-arch `*) echo "Unsupported arch"; exit 3 ;;` guard.
  - Fix Windows `python3` `shlex.split` backslash escaping (`posix=(os.name != 'nt')` or raw-safe split).
- **`.github/workflows/ci.yml`:** use `.exe` suffix on Windows build and run a real cross-OS binary smoke check (`loup-bin version`, `loup-bin doctor`, `loup-bin docs audit`).
- **`CHANGELOG.md`:** create clean Keep-a-Changelog file documenting current capabilities; unify Action version examples across `README.md` and `internal/setup/init.go`.
- **`internal/setup/init.go` (`gitlabCIYAML`):** include a clean binary-install / cache snippet so generated `.gitlab-ci.yml` runs out of the box.

### 15D.2 Missing Critical E2E & Subprocess Latency Tests
- `cmd/loup/spec15_e2e_test.go`:
  1. `loup ctx <file>#<Symbol>` single + batch multi-symbol read + `--refs` + `--trace` E2E.
  2. `loup test --dry-run` + real execution on a temp Go repo AND monorepo Go sub-module (`services/api/go.mod`) AND BaseRef wrapper tampering refusal!
  3. `loup docs audit` zero-write guarantee (verifies `.git/loup/` is NOT created!) + `loup docs audit --migrate --apply` round-tripped through `docindex.ParseKBNote` (`ExplicitApplies == true`).
  4. `loup init` (local) → `loup init --uninstall` asserting **100% clean `git status --porcelain`**.
  5. `loup ci` multi-sink artifacts (`--sarif-out`, `--fix-packet-out`, `--receipt-out`, `--review-out`, `--changed-tests-out`) + shallow-clone `fetch-depth: 1` fail-closed Exit 3!
  6. Universal hook adapters (`gemini`, `antigravity`, `windsurf`, `grok`, `cursor`) install → stdin/stdout protocol verification → clean uninstall!
- `eval/bench_oss_test.go`: add real subprocess `loup hook pre` / `post` / `stop` latency measurements alongside in-process numbers.

---

## Acceptance Criteria (Final Pre-GA Gate)
1. `go vet -tags gotreesitter_no_copyleft ./...` → 0 errors.
2. `go test -tags gotreesitter_no_copyleft -count=1 -p 4 ./...` → 100% PASS across all packages + all eval suites.
3. `CGO_ENABLED=0 go build -tags gotreesitter_no_copyleft -ldflags="-s -w"` → clean static binary.
4. `loup doctor` → **0 files > 800 LOC**, 0 errors.
5. `loup rule test` → **8/8 DAG rules PASS**.
6. `loup docs audit` → **Grade A, 0 bytes written**.
7. `loup check --explain` → **0 blockers**.

---

## Red-Team Amendments (Locked Before Implementation)

All 10 P0 & 5 P1 findings from Skeptical Red-Team Review are mandatory invariants:

1. **P0-1 (`tamper.go` + `security_text.go`):** Keep `auto_wrap_allow = false` (commented) in newly generated `loup.toml` (never self-trigger `HardBlocker` `loupTOMLWeakensDefaults`). Register `.gemini/settings.json`, `.agents/hooks.json`, `.windsurf/hooks.json`, `.grok/hooks/loup.json` in `isLoupInitSetupFile`, `isPolicyFile`, `isAIInstructionFile`; add `.gemini/settings.json` to `UNSAFE_MCP_CONFIG`.
2. **P0-2 (`FormatAgentOutput` & Antigravity/Gemini/Cursor protocol):** Check `dec.AdditionalContext` before Claude-shaped `dec.StdoutJSON` for non-Claude dialects (or emit dialect-specific JSON directly). Add `"antigravity"` to `AutoWrapCommandWithRepo`, extract `CommandLine` in `ExtractCommand()`, emit `{"decision":"ask"|"allow","overwrite":{"CommandLine":"..."}}` for Antigravity, emit valid JSON `{}`/`{"decision":"allow"}` for all Gemini phases, and omit dead `SessionStart` on Antigravity (no `PreCompact`).
3. **P0-3 (`ResolveHookBinary` & quoting):** Prefer stable `exec.LookPath("loup")` / `~/.local/bin/loup` BEFORE `os.Executable()` (skipping `*.test*` / `os.TempDir()`). Use quote-aware tokenization in `isExactLoupHookCmd` and `doctor.go`; pass unquoted JSON-escaped path to `renderOpenCodePluginJS`; add `.claude/settings.local.json` + new local hook files to `localExcludes`; keep bare `"loup"` in all repo-committed MCP files (`skill.go`).
4. **P0-4 (Warm MCP freshness):** Replace `openRepoAndConfig` + `HeadSHA` with `gitrepo.OpenFast`, but do **NOT** skip `DirtyAndUntrackedPaths` via `stat(.git/index)`.
5. **P0-5 (`loup test` monorepo wrapper trust):** Join `spec.Dir` (`path.Join(spec.Dir, ...)`), require `diffBase != ""`, compare `NormalizeLF(BaseRef blob)` vs symlink-safe `repo.ReadWorkingFile` (plus `gradle/wrapper/*` / `.mvn/wrapper/*`), and pass full path on Windows to avoid `exec.ErrDot`.
6. **P0-6 (Vanilla Next.js 15 `@theme inline`):** Require `StrictTailwindV4` OR `>= 1` non-background/foreground semantic color token (`primary`, `secondary`, `accent`, `surface`, `card`, `muted`, `destructive`, `ring`, `brand`, `ink`, `canvas`, `border`) even in `@theme` / `tailwind.config.*`, and check `p.HasDESIGNMD`.
7. **P0-7 (Release & Action):** Keep GoReleaser free of external `syft` binary dependency (use `go test` gate + `actions/attest-build-provenance@v2`); strip matching outer quotes cleanly on Windows in `action/action.yml` instead of raw `posix=False`.
8. **P0-8 (Agent detection):** Detect local `antigravity` ONLY via `.agents/hooks.json` (never `.agents/`), and separate `DetectGlobalAgents()` (hook-capable harnesses) from skill-only CLIs (`kimi`, `aider`).
9. **P0-9 (800-LOC pre-edit extractions):** Extract `cmd/loup/cmd_session_state.go`, `cmd/loup/cmd_ctx_symbol.go`, `cmd/loup/cmd_docs_audit.go`, `internal/hooks/protocol.go`, `internal/hooks/install_universal.go`, `internal/graph/resolver_polyglot.go`, and `internal/graph/manifests_polyglot.go` before adding new logic.
10. **P0-10 (`baseline capture --repo`):** Keep `HardBlocker` strictly non-baselinable; namespace advisory baseline keys (`adv:` prefix) so baselined advisories never mask future `SevBlocker` promotions; align `baseline tighten`.
11. **P1 Refinements:** Clean `#Symbol` disambiguation (`LastIndexByte('#')`, reject `#L10-L20`, list multiple same-file matches); sanitize `session-state.jsonl` (256 KiB cap, strip control/bidi/prompt delimiters) assembled in Layer 8; safe `loup wt new` local-hook copy (`os.OpenRoot`, untracked-only, absent-in-dest, `0o600`, `<=256 KiB` + `local.toml`); gate Strike-1 `[CONTEXT]` to assertion/crash/contract/memory (skip syntax/lint); use `repo.IsShallow` bool field; `--stage -z` + `--others --exclude-standard -z` in `ListWorkingFiles`; explicit `shell: bash` in `.github/workflows/ci.yml`.

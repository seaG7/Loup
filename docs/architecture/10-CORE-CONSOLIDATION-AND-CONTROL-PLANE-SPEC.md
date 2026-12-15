# Spec 10 — Core Consolidation, Soundness Hardening & AI Verification Control Plane (Red-Team Hardened)

**Status:** Red-Team Audited & Hardened — Ready for Implementation  
**Scope:** Ideological refocus, P0 soundness fixes, security-hardened Verification Control Plane (`--ingest` + `[[adapters]]`), compact posting-list search, static SCIP compiler-precision graph overlay, and AST-verified memory across `D:\Reps\Loup`.  
**Hard Constraints:** Pure Go (`CGO_ENABLED=0`), `-tags gotreesitter_no_copyleft`, zero background daemons, zero external CDNs, `$0 LLM` core, strict 8-layer acyclic DAG (`.loup/rules/loup-dag.toml`), strict `<= 800 LOC` per non-test source file.

---

## 1. Strategic Identity & Empirical Grounding (2024–2026 Evidence)

Five independent audits (2024–2026 academic/industry research, GitHub competitor teardowns across 4 niches, and a full internal codebase audit of Loup's `58.3k` LOC) established:

1. **Static prose MD dumps hurt agents; on-demand AST/graph slices help:** ETH Zurich (`arXiv:2602.11988`) found LLM-generated repo context files lower pass rates (`-3%`) while raising cost (`+20%..+23%`) and tool calls (`1.6×–2.5×`). Chroma (*Context Rot*, 2025) showed 18/18 frontier models degrade as context grows. Conversely, on-demand AST/code-graph retrieval (RepoGraph ICLR 2025 `+32.8%`; LocAgent ACL 2025 `92.7%` file localization) and CLI-first progressive disclosure (`80%–99%` fewer schema tokens than sprawling MCP servers) deliver real wins.
2. **AI reward hacking & quality decay are structural:** METR (2025) measured `30.4%–70%` test-cheating rates on frontier models even when explicitly forbidden; OpenAI (`arXiv:2503.11926`) showed CoT monitors trigger obfuscation; GitClear (2025/2026) measured `-70%` refactoring and `+81%` copy-paste growth; Veracode (2025) & BaxBench (ICML 2025) showed `45%–50%+` security failure rates in functionally working AI code.
3. **Unclaimed Blue-Ocean Wedge:** Incumbents own generic shell compaction (`rtk` ~90k★), worktree CRUD (`worktrunk` ~13k★ + `claude -w`), narrative diagram generation (`archify` ~100k★), token billing (`ccusage` ~20k★), and single-domain linters (`ast-grep`, `Opengrep`, `Gitleaks`, `TruffleHog`, `Squawk`, `oasdiff`, `Ruff`, `Biome`). **Zero** tools unify: **(a)** polyglot AST test anti-cheat, **(b)** `BaseRef` policy & diff-aware toolchain-config anti-tampering, **(c)** unified external-linter SARIF/JSON ingestion with AST baselines & `$0` GitHub inline PR reviews (bypassing GHAS SARIF paywalls), and **(d)** pull-based graph context + clustered failure briefs in one pure-Go binary.

> **Product Definition:** Loup is the deterministic, `$0 LLM` **AI Code Integrity Control Plane & On-Demand Graph Harness** across Claude Code, Codex, Cursor, OpenCode, and CI.

### Explicit Non-Goals
- **No** distributed task-tracker / Dolt DB (`beads`), background LLM memory daemon (`claude-mem`/`Mem0`), or bundled 600 MB GGUF runtimes (`qmd`).
- **No** cold per-CLI LSP subprocess spawning (cold workspace loads take 4–45s and leak zombie child trees on Windows; compiler precision comes from static **SCIP** + `[[adapters]]` compiler checks).
- **No** new investment in worktree CRUD (`wt new/rm/prune/merge`), general shell proxying (`ls`/`cat`/`git diff`), or HTML Studio GUI expansion (`internal/mapgen`).
- **No** chasing regex feature parity with TruffleHog/Squawk/Opengrep/oasdiff — freeze built-in Day-0 backstops and **ingest specialist tools** through the Control Plane.

---

## 2. Architectural Invariants & DAG Compliance

1. **8-Layer Acyclic DAG (`.loup/rules/loup-dag.toml` — 7/7 rules PASS):**
   - `internal/verify` (Layer 5) and `internal/digest` (Layer 5) stay strictly isolated.
   - **Control Plane Assembly:** Layer 8 (`cmd/loup/cmd_ingest.go`) invokes `internal/digest` parsers (and opt-in `[[adapters]]`) to produce `[]model.Finding`, passing them into `verify.Run` via `verify.Options.ExternalFindings` + `verify.Options.SupersededRules`.
   - `internal/graph` (Layer 3) stays pure & subprocess-free: `internal/graph/scip.go` depends ONLY on stdlib + `internal/model` + `internal/astcore`.
   - `internal/layout` (Layer 3) keeps `0` `internal/*` imports.
2. **800-LOC Per-File Budget:** Every non-test source file (`*.go`, `*.js`) strictly `<= 800 LOC`.
3. **Backwards Compatibility:** Existing CLI subcommands (`ci`, `review`, `view`, `digest`, `kb`, `wt`) remain callable as thin aliases so no user workflow breaks.

---

## 3. Block A — Core Consolidation, Fast Hooks & AST-Verified Memory

### A1. Unified 7-Verb CLI Surface & Single Source of Truth (`cmd/loup/main.go`, `README.md`, `cmd_ci.go`)
- Reconcile `README.md`, `cmd/loup/main.go`, and `loup init` around **one canonical 7-verb daily workflow**:
  1. `loup init` — Zero-footprint local or `--team` setup (auto-detects stack, agents, and existing repo linters -> prints ready-to-use `[[adapters]]` config snippets!).
  2. `loup ctx` — Pull-based, token-budgeted code-graph context, Leiden community context & lazy AST-elided skeletons.
  3. `loup search` — Compact posting-list code + memory + docs + `--ast` structural search.
  4. `loup check` — Deterministic AI integrity Control Plane (`--ci`, `--review`, `--ingest`, `--adapters`, `--worktrees`, `--fix`, `--fix-external`, `--mutate`, `--format github-review|sarif`).
  5. `loup wrap` — Clustered test/build failure brief (`--stdin` absorbs `loup digest`).
  6. `loup rule` — Architecture boundaries (`boundary_deny`, `public_interface`, `layers`, `independence`), structural rules, `test`, `backtest`.
  7. `loup remember` — AST-anchored, git-shared invariants & decisions (`--anchor`, `--reverify`, `--supersede`, `--forget`).
  *(Operations/advanced commands `doctor`, `mcp`, `hook`, `map`, `stats`, `tune`, `baseline`, `wt`, `ci`, `review`, `view`, `digest`, `kb` remain available under `loup --help --all`.)*
- Add `--format github-review` support onto `loup ci` as well (aligning `cmd_ci.go` with `cmd_verify.go`) and add `--ingest` / `--adapters` onto `loup baseline capture` (`cmd_ci.go`).
- Synchronize `README.md` with actual commands, 6-tool Micro-MCP footprint, and CLI-first + `SKILL.md` progressive disclosure philosophy.

### A2. Fix Silent `loup init --local` Failure for Non-Claude Agents & Worktree-Safe Exclude (`internal/hooks/install.go`, `cmd/loup/cmd_ops.go`)
- Add `Skipped []SkippedHook` (`Agent`, `Reason`, `SuggestedCmd`) to `hooks.InstallResult`.
- In `scope == "local"`:
  - `claude`: writes `.claude/settings.local.json` (git-ignored).
  - `codex` / `cursor` / `opencode`: run ONE batched `git ls-files -- .codex/hooks.json .cursor/hooks.json .opencode/plugins/loup-hook.js` check (degrading gracefully if `repoRoot` is not a git repo, preserving unit tests on bare `t.TempDir()`!).
    - If **untracked**: install locally AND manage entries in **`filepath.Join(repo.CommonDir, "info", "exclude")`** (resolved via `gitrepo.OpenFast`, NEVER `<repoRoot>/.git/info/exclude` which crashes in linked git worktrees!) inside idempotent `# --- LOUP-LOCAL-HOOKS ---` markers.
    - If **already tracked** by the team: never overwrite silently — record in `res.Skipped` with explicit hint (`loup hook install --agent <ag> --scope global` or `loup init --team`).
  - `UninstallWithScope(..., "local")` cleanly removes only Loup-managed entries from `<CommonDir>/info/exclude`.

### A3. Fix Real Hook Latency Bugs, Minimal Default Profile & Compact Matcher (`internal/hooks/`, `cmd/loup/cmd_hook.go`, `config.go`)
- **Fix the actual `PreToolUse` latency bug (`internal/hooks/jit_hubs.go:24`):** Replace `loadBoundedPostFacts` + `graph.Build(...)` on first edit with `<1ms` `LookupJITIndex` (reading the precomputed `<cacheDir>/jit-index.json` already built in `lifecycle.go:203`!).
- **Fix `loup hook stop` latency (`cmd/loup/cmd_hook.go:120-133`):** Skip `indexDocs` completely when zero `.md`/`.mdc` files are in `changes`!
- **Fix Claude Code `SessionStart` / `PreCompact` replay leak (`internal/hooks/install.go:260-262`, `lifecycle.go`):**
  - Register `SessionStart` with `"matcher": "compact"` so post-compaction ground-truth state (`<400` tokens: modified symbols, failing rules, paired tests) ONLY fires after actual compaction (never leaking stale snapshots onto unrelated fresh sessions), and consume/delete `compact-<hash>.json` after one restore!
- **Introduce Hook Profiles (`[hooks] profile = "minimal" | "standard" | "full"`):**
  - Add `InstallWithProfile(repoRoot, agent, scope, profile, dryRun)` (keeping `Install` & `InstallWithScope` backwards-compatible for existing tests while `loup init` defaults to `profile = "minimal"` unless `--full-hooks` is passed!).
  - `minimal` (default for `loup init`): `PreToolUse` (destructive shell + tamper guard + `<1ms` soft-lease + `<1ms` `LookupJITIndex`, zero `AutoWrap`, zero `facts.cbor.zst` load) + `Stop` (fast diff gate).
  - `standard`: adds `PostToolUse` + `SubagentStop`.
  - `full`: adds `PreCompact` + `SessionStart(matcher:"compact")` + optional `AutoWrap`.

### A4. Freeze Peripheral Surface & Clean Generated Docs (`internal/docs/`, `internal/mapgen/`, `internal/worktree/`)
- Remove volatile exact line numbers (`L286`) from `docs/loup/DATA.md` (stable `Symbol | Source` table so routine edits stop failing `loup docs check`).
- In `docs/loup/METRICS.md`, omit metric sections with `0` runs or `insufficient_history` instead of writing empty boilerplate.
- Freeze `internal/mapgen` HTML Studio scope (maintenance only) and demote `loup wt` CRUD to advanced/compatibility commands while spotlighting `loup check --worktrees` + `PreToolUse` semantic collision checks.

### A5. AST-Anchored Self-Verifying Memory (`internal/model/`, `internal/docindex/`, `internal/verify/memory_check.go`, `cmd/loup/cmd_remember.go`)
- *(Note: native `.claude/rules/*.md`, `.cursor/rules/*.mdc`, `docs/adr/*.md` ingestion and exclusive `.loup/memory.jsonl` writes ALREADY exist; keep read-only migration for legacy `.loup/memory.md`.)*
- Raise `MaxMemoryRunes` from `240` to `480`.
- Extend `model.MemoryRecord` with optional:
  - `Anchors []string` (`json:"anchors,omitempty"`, e.g. `["internal/graph/graph.go#Graph"]`) — validated against `HasUnsafePromptRunes` and `..` path traversal on write/load!
  - `AnchorHashes map[string]string` (`json:"anchor_hashes,omitempty"`) — short SHA-256 of a **type-only normalized signature** (stripping comments, whitespace, and Go/TS/Py parameter names so harmless param renames never false-positive!).
- Add `--anchor <path#Symbol>` (repeatable) and `--reverify <id>` to `loup remember` to compute/refresh `AnchorHashes` against the live AST.
- Add `internal/verify/memory_check.go`:
  - Emits `MEMORY_ANCHOR_STALE` (`SevAdvisory`, `AdvisoryOnly: true`) strictly scoped to `changedPaths` (loading `.loup/memory.jsonl` from `HeadRef` in `--ci` so a PR that updates the memory in the same commit clears cleanly!).
  - Inside `loup ctx` and `loup_memory`, annotate any active memory whose anchor is missing or signature-drifted with inline **`[STALE: anchored symbol changed]`**.

---

## 4. Block B — P0 Correctness, Soundness & Signal-to-Noise Fixes

### B1. Fix Taint Analysis Soundness & Performance Bugs (`internal/verify/taint_go.go`, `taint_cst.go`, `engine.go`)
1. **Branch-Scoped Allowlist (`taint_go.go:147-178`):**
   - Clone `allowlisted` strictly for the positive `then` branch of non-negated `if isGoAllowlistCond(s.Cond)` (explicitly rejecting unary `!` negated guards!) and strictly for non-`default` `case` arms of `switch` — NEVER mutating the parent `allowlisted` map across `else`, `default:`, or post-branch statements!
2. **Eliminate Substring Sanitizer Bypass (`taint_cst.go:143`):**
   - Stop running `cstTrueSanitizerRe.MatchString(rhsText)` over the whole RHS string.
   - Inspect the CST RHS node structurally: taint is cleared ONLY when the **outermost** expression node is a true sanitizer call (`parseInt(x)`, `Number(x)`, `int(x)`, `float(x)`, `strconv.Atoi(x)`, `escape(...)`, `encodeURIComponent(...)`) wrapping the expression directly — NEVER when concatenated (`+` / template literal) with an unsanitized tainted variable!
3. **Pass Precomputed `added` Map (`engine.go:255` -> `taint_go.go`):** Reuse `addedByPath` instead of recomputing `diffAddedLines` LCS DP per file.

### B2. Go Build Tags & Platform File Awareness (`internal/astcore/buildtags.go`, `internal/graph/symbol_edges.go`)
- Add new `internal/astcore/buildtags.go` (keeps `go_parser.go` under 800 LOC!) using Go stdlib `go/build/constraint`:
  - Populates `FileFacts.BuildTag string` from `//go:build ...` / `// +build ...` comments AND standard Go OS/arch filename suffixes (`_windows.go`, `_linux.go`, `_darwin.go`, `_unix.go`, `_wasm.go`, `_amd64.go`, `_arm64.go`).
- In `internal/graph/symbol_edges.go`:
  - Change `byGoPkgSym[pkgDir][symName]` from single `uint32` to **`[]uint32`** so mutually exclusive platform files (`browser_windows.go` vs `browser_other.go`) coexist cleanly without overwriting each other!
  - Prefer matching `BuildTag` / untagged variant when resolving, or link all variants so cross-platform symbols NEVER trigger false `PARTIAL_REFACTOR_BROKEN_CALLER` or `ORPHANED_EXPORT_INTERNAL`.

### B3. Compact 64-Lane Callee-Preserving MinHash (`internal/astcore/minhash.go`, `universal_parser.go`, `custom_lang.go`, `slop_guard.go`, `cochange.go`)
- Upgrade `MinHashSig` to **`[64]uint32`** (256 bytes — 4× lower variance than 16 lanes at half the size of `[64]uint64`) stored as **`*MinHashSig`** (`cbor:"...,omitempty"`) on `SymbolDecl` and `TestCaseAST` so structs/interfaces/consts/short funcs serialize **0 bytes** in `facts.cbor.zst`!
- Update **BOTH** LSH consumers to **16 bands × 4 lanes (`[4]uint32`)**:
  - `internal/verify/slop_guard.go` (`CheckCloneReuseHints`)
  - `internal/analytics/cochange.go` (`ComputeCloneRatio`)
- Fix `tokenizeNormalized` in `internal/astcore/minhash.go`:
  - Strip `/* ... */` multi-line block comments cleanly.
  - Only strip `#` line comments for `#`-comment languages (Python, Ruby, Shell, YAML, TOML, Perl, R — NEVER C/C++/Rust/C#!).
- Fix BOTH `internal/astcore/universal_parser.go:115,188` AND `internal/astcore/custom_lang.go:310` to call `ComputeProdMinHash` (with language-aware comment stripping) on non-test functions.
- Enforce `minCloneTokens >= 25` **strictly inside `ComputeProdMinHash`** (never inside `ComputeMinHash` used for short `TestCaseAST` move-matching so `eval/pr-integrity` stays 100% intact!).
- Bump `model.CacheSchemaVersion` from `9` to `10`.

### B4. Fix Analytics Causality & Squash-Merge Survival (`internal/analytics/runs.go`, `survival.go`)
- **`Digest1ShotFixRate` (`runs.go:305-317`):** Add `CmdTarget string` (normalized test/lint command target) to `WrapRunEvent` and match `(Branch, CmdClass, CmdTarget)` before crediting a PASS after FAIL as a 1-shot fix!
- **`FirstGreenRate` (`runs.go:341-358`):** Deduplicate consecutive clean-tree runs on identical `(Branch, HeadSHA)` so re-running `loup check` twice does not inflate `FirstGreenRate`.
- **Squash-Merge Survival (`survival.go:23` ONLY — do NOT touch `cochange.go`!):** Raise `survival.go`'s `DefaultMaxChangesetFiles` from `30` to `80` (ignoring generated/lock/vendor paths before counting!) and record `SkippedBulkCommits int` so squash-merge repos (like Loup itself) compute real survival metrics while keeping `eval/adapt-analytics`'s 45-file bulk-skip gate in `cochange.go` 100% green!

### B5. Fix Existing `public_interface` Rule & Tighten Overlapping Regex Linters
- **Fix `evalPublicInterface` (`internal/rules/arch_rules.go:284-314`):**
  - Honor `r.ExcludeTests` and `r.AllowTypeOnly`.
  - For Go files (where `DirectDependencies` fans out to all files in an imported package dir), verify internal-file imports using `SymbolBlastRadius` / `symFileOut` (or exported-file ownership) so cross-package Go imports never false-positive!
- **Freeze overlapping regex linters (`secrets_ac.go`, `sql_lint.go`, `taint_*.go`, `env_openapi.go` breaking diff):** Keep them as fast zero-config Day-0 backstops that cleanly yield to specialist adapters when enabled in Block C1.

---

## 5. Block C — Security-Hardened Verification Control Plane, Compact Inverted Search & SCIP Graph

### C1. AI Verification Control Plane: `loup check --ingest` & Security-Hardened `[[adapters]]`
1. **Layer 5 (`internal/digest/adapters.go` + new `internal/digest/adapters_extra.go`):**
   - Add `ParseGitleaksJSON(raw []byte)` (marks secrets `HardBlocker: true`), enhance `ParseSARIF` for `opengrep`/`trivy`/`osv-scanner`/`zizmor`/`ruff`/`golangci-lint` AND extract SARIF `fixes[].artifactChanges[]` metadata (`SARIFReplacement` with `URI`, `StartLine`, `StartCol`, `EndLine`, `EndCol`, `ColumnKind`, `InsertedText`), and add `DetectAndParseExternal(format string, raw []byte)`.
   - **Severity discipline (prevents merge-queue surprise blocks!):** Set `AdvisoryOnly: true` on all non-error (`warning`/`note`/unverified) external findings so `stage.go` never auto-promotes linter warnings to Blockers (unless adapter explicitly sets `promote_warnings = true`). Mark verified secrets (`gitleaks`, `trufflehog` `Verified == true`) as `HardBlocker: true`.
   - **Fix `normalizeSARIFURI` security (`adapters.go:328`):** Reject `..` path segments, reject absolute paths outside repo root, and never silently strip leading `/` on POSIX `/etc/passwd`!
2. **Layer 1 (`internal/config/config.go`) & Anti-Tamper (`internal/verify/tamper.go` extracted from `security_text.go`):**
   - Add `AdapterSpec` (`Name`, `Format`, `Command []string`, `FilesArg`, `Scope []string`, `Supersedes []string`, `Domain string`, `TimeoutSec int`, `Optional bool`, `PromoteWarnings bool`) under `[[adapters]]` in `loup.toml`.
   - **Security Guardrails (Red-Team Mandatory):**
     - Load `[[adapters]]` **strictly from `BaseRef`** (`LoadTrustedPolicyConfig`).
     - Include `Adapters` in **BOTH** `loupTOMLPolicyFieldsChanged` AND `loupTOMLWeakensDefaults` (rejecting malicious Day-0 `[[adapters]]`!).
     - **Explicit execution opt-in:** Require `--adapters` flag (or `LOUP_ALLOW_ADAPTERS=1`) even in `--ci` so cloning an untrusted repo and running `loup check --ci` NEVER executes repo-declared commands automatically!
     - **Strict Binary & Flag Allowlist (`cmd/loup/cmd_ingest.go`):**
       - `command[0]` MUST be a bare tool name in the strict allowlist (`squawk`, `oasdiff`, `gitleaks`, `trufflehog`, `biome`, `ruff`, `golangci-lint`, `opengrep`, `semgrep`, `trivy`, `oxlint`, `ast-grep`, `zizmor`, `osv-scanner`, `go`, `tsc`, `pyright`, `cargo`).
       - Reject any `/` or `\` in `command[0]`, reject interpreters (`sh`, `bash`, `cmd`, `powershell`, `pwsh`, `python*`, `node`, `perl`, `ruby`, `env`), verify `exec.LookPath(command[0])` does **NOT** resolve inside `repo.TopLevel` (blocks poisoned `node_modules/.bin/`!), and reject mutating/exec flags (`-c`, `-e`, `--exec`, `--fix`, `--write`, `--unsafe`).
       - When `files_arg == "append"`, insert `"--"` before changed file paths (and reject/prefix `./` on any path starting with `-`).
       - Support `{tmp}` confined output-file placeholders (`os.MkdirTemp`) and OS process-tree kill on timeout (Windows Job Object / Unix `Setpgid`) so timed-out linters never leak zombie child processes!
     - **Execution Order:** Run `CheckRuleTamperingWithTOML` + `TOOLCHAIN_CONFIG_TAMPERING` **BEFORE** executing any `[[adapters]]` command (blocks untrusted PR `eslint.config.mjs` / `pyproject.toml` plugin execution!).
3. **Layer 8 (`cmd/loup/cmd_ingest.go`) & Layer 5 (`internal/verify/engine.go`, `engine_pipeline.go`):**
   - Add repeatable `--ingest <format>:<path>` (parsing `format:` ONLY when left prefix matches known keyword `auto|sarif|gitleaks|trufflehog|squawk|oasdiff|biome|ast-grep`, preventing Windows `C:\...` drive-letter breakage; `io.LimitReader` capped at 32 MiB!) and `--ingest-scope=diff|file|repo` (default **`diff`**!).
   - **Crash-Safe Superseding:** Handle tool exit codes `0` AND `1` (findings present); ONLY populate `SupersededRules` when the adapter actually executed AND parsed cleanly (never disabling Loup's Day-0 backstop if `squawk`/`gitleaks` crashed or was missing!). Emit `ADAPTER_EXECUTION_FAILED` (`SevBlocker` if `!Optional`) or `ADAPTER_SKIPPED` (`AdvisoryOnly: true` if `Optional`).
   - **Diff-Hunk Filtering & Canonical Semantic Dedup (`verify/engine_pipeline.go`):**
     - Under `--ingest-scope=diff`, filter external findings to `AddedLinesByPath` (exempting file-level tools like `oasdiff` / lockfile SCA where `Line <= 1`) so ingesting a repo-wide SARIF never dumps 500 pre-existing warnings from untouched lines!
     - Deduplicate built-ins vs external findings using canonical semantic domain (`secret`, `sql`, `openapi`, `sast`, `lint`) on `(File, Line±1, Domain)` + `SupersededRules` (preferring the specialist tool), then run all findings through `BaseRef` policy, AST-anchored `.loup/baseline.json`, Delivery Risk, SARIF export, and `$0` GitHub inline PR review!
4. **Safe SARIF & `ENV_VAR_UNDOCUMENTED` Autofixes (`verify/autofix.go`, `verify/env_openapi.go`, `review/sarif_github.go`):**
   - Translate SARIF `fixes[]` (`startLine`/`startColumn` honoring `columnKind: utf16CodeUnits | unicodeCodePoints`) via `os.OpenRoot` into LF-normalized UTF-8 `model.TextEdit`s (never trusting raw CRLF `byteOffset`!).
   - Reject any SARIF fix where `fix.File != finding.File`, `fix.File` is outside the git diff, or matches `autofixDenyReason` (add `.claude/rules/` to `isAIInstructionFile` in `security_text.go:543`, AND deny `.github/workflows/**`, `.gitlab-ci.yml`, `Makefile`, and linter configs!).
   - Gate external SARIF autofixes behind explicit `--fix-external` (separate from `--fix`).
   - Attach `ENV_VAR_UNDOCUMENTED` pure-insertion `TextEdit` inside `CheckEnvAndOpenAPIDrift` (seeding `ExpectedHashes[envFile]` in `cmd_autofix.go`) and fix `sarif_github.go:61,210` to allow pure insertions (`EndByte == StartByte && Replacement != ""`).

### C2. Diff-Aware Toolchain Anti-Tampering (`internal/verify/tamper.go`)
- Add `CheckToolchainConfigTampering` (extracted with `CheckRuleTampering*` into `internal/verify/tamper.go` to keep `security_text.go` <600 LOC!):
  - **Pure ignore files** (`.gitleaksignore`, `.semgrepignore`, `.eslintignore`): emit `TOOLCHAIN_CONFIG_TAMPERING` (Tier B `NoInlineWaiver: true`, Blocker in PR/CI) on any **added** non-comment ignore entry in a code/test commit.
  - **Linter & CI configs** (`.golangci.yml/.yaml`, `ruff.toml`, `.ruff.toml`, `biome.json/.jsonc`, `oxlint.json`, `.eslintrc*`, `eslint.config.*`, `.github/workflows/*.yml/.yaml`, `.gitlab-ci.yml`): inspect added/removed diff lines and block **ONLY on weakening deltas**:
    - Added disable/ignore/skip/exclude directives (`disable`, `ignore`, `exclude`, `"off"`, `continue-on-error:\s*true`, `allow_failure:\s*true`, `\|\|\s*true`, `--no-verify`, `if:\s*false`), OR
    - Removed/commented-out `loup check`, test, lint, or security steps!
  - Legitimate feature PRs adding a new CI job or stricter linter rule pass with **0% false positives**!
- Also add `strings.HasPrefix(l, ".claude/rules/")` to `isAIInstructionFile` so `.claude/rules/*.md` is protected against Unicode backdoors and autofix tampering.

### C3. Compact Posting-List Inverted Search, Memory BM25, MCP Decoupling & Safe Local Embeddings (`internal/docindex/`, `cmd/loup/cmd_mcp*.go`)
1. **Single-Representation Inverted Index (`internal/docindex/inverted_index.go`, `code_search.go`):**
   - Replace O(N) linear doc/trigram scans with compact posting lists (`TermPostings map[string][]TermPosting`, `TrigramPostings map[uint32][]uint32` using packed `uint32` trigram keys) + lightweight `DocMeta []CodeDocMeta` (`Path`, `DocLen`, `IsTest`, `ContentHash`).
   - **Never double-serialize** forward `FieldTF`/`Trigrams` alongside posting lists! Apply **stop-trigram pruning** (skip trigrams with `DF > 40%` of docs) to keep `search.cbor.zst` compact and fast (<25ms load on 5k-file repos). Bump `SearchCacheSchemaVersion = 3`.
   - Raise file size cap `128 KiB -> 512 KiB` (skipping minified files with avg line length `> 500`), raise body unique terms `1024 -> 4096`, and index test files (`IsTest: true`, weighted `0.35×` by default, `1.0×` with `--include-tests` / `include_tests: true`).
2. **Real Memory BM25 & Cached DocIndex (`internal/docindex/bm25.go`, `memory.go`):**
   - Upgrade `SearchMemories` from naive word-overlap to fielded BM25 + trigram + kind boost (`invariant > pitfall > decision > convention` matching `model.MemoryRecord`) + path-scope boost.
   - Cache tokenized doc/KB index on `DocIndex` so queries don't re-tokenize every note from scratch.
3. **Decouple `.md` Edits from Code AST Rebuild in `cmd_mcp.go:261-268`:**
   - Dirty `.md`/`.mdc` edits only refresh `docindex` + memories — zero full code AST / CSR graph rebuild!
   - Add camelCase/subsequence fuzzy matching to `loup_symbol(mode="find")` (`"SBR"` -> `SymbolBlastRadius`).
4. **Local-Only Opt-In Semantic Embeddings (`internal/docindex/embeddings.go`):**
   - **Security rule:** NEVER read `embed_url` from repo-committed `loup.toml`! Load strictly from `<cacheDir>/local.toml` (`ApplyLocalOverrides`) or `LOUP_EMBED_URL` / `LOUP_EMBED_MODEL` env vars, disabled when `cfg.IsOffline()` is true.
   - Enforce loopback-only at the **socket `DialContext` IP level** (every resolved IP must satisfy `ip.IsLoopback()`, rejecting IPv4-mapped non-loopback) and reject HTTP redirects (`http.ErrUseLastResponse`).
   - Disk-cache vectors by `(contentHash, model)` in `<cacheDir>/embeddings.cbor.zst` and fuse cosine similarity into RRF(`k=60`).
5. **Structural AST Search (`loup search --ast "<pattern>"` & `loup_search(ast_pattern:...)`):**
   - Reuse `internal/rules/struct_engine.go` for instant read-only structural code search across repo files without writing a TOML rule file.

### C4. Static SCIP Compiler-Precision Overlay, Lazy AST-Elided Skeletons & Leiden Flows (`internal/graph/scip.go`, `internal/docs/`)
1. **Static SCIP Overlay (`internal/graph/scip.go` — zero daemon, zero proto runtime dep!):**
   - Auto-detect `.loup/index.scip` or `index.scip` (capped at `64 MiB` DoS limit).
   - Minimal pure-Go proto3 wire decoder (explicitly handling **packed repeated varints** wire type `2` for `Occurrence.range`, bounded slice allocations) that extracts cross-file definition/reference edges (`SymbolRole.Definition = 0x1`) and overlays `ConfCompiler` edges onto Loup's CSR graph — resolving Go interfaces, TS structural types, Rust traits, and Java/C# polymorphic calls at `<20ms`!
2. **Lazy On-Demand Aider-Style AST-Elided Skeletons (`internal/docs/skeleton.go`, `ctx_ppr.go`):**
   - Extract elided struct fields / interface methods / enum variants **lazily from disk via `os.OpenRoot`** ONLY for the top `<= 3` primary matched files in `loup ctx` (zero `facts.cbor.zst` bloat!), capped at `<= 8` members/type (`// ...(+N more)`) and strictly `<= 40%` of `budgetChars` (preserving `eval/docs-roi` `<= 1200*4` budget!).
   - Surface Loup's 2-phase Leiden `FunctionalClusters()` and top entrypoint flows in `loup ctx` & `loup_context`.

### C5. Expanded Coverage-Guided Mutation & Real-World Corpus FP Eval Suite (`internal/verify/mutate*.go`, `eval/corpus-fp/`)
- *(Go `-coverprofile` already exists in `mutate_ast.go:371-423`.)* Extend coverage-guided filtering to Python (`pytest --cov` if available) and cross-package Go callers when a mutated package has 0 local `*_test.go` files.
- Create **`eval/corpus-fp/eval_test.go`** locking every Spec 10 invariant as permanent CI regression tests:
  1. Multi-OS Go package (`//go:build windows` vs `//go:build !windows` + `_windows.go`/`_other.go`) -> 0 false `BROKEN_CALLER` / `ORPHANED_EXPORT`.
  2. 64-lane `[64]uint32` MinHash precision + C++/Rust `#include`/`#[attr]` + `/* ... */` comments -> 0 boilerplate FPs, 100% real clone recall, and `eval/pr-integrity` moved-test matching intact.
  3. Taint branch-scoping (`if allowed { ... } else { SQLi }` -> BLOCKER) + CST `"SELECT " + id + int(limit)` -> BLOCKER.
  4. Control Plane `--ingest` end-to-end (SARIF + Gitleaks + Squawk + OASDiff -> diff-hunk filtering, crash-safe superseding, semantic dedup, `AdvisoryOnly` non-promotion, AST baseline capture/ratchet, `$0` GitHub inline review) + `TOOLCHAIN_CONFIG_TAMPERING` diff-aware weakening vs clean feature CI PR (0% FP!).
  5. Adapter security tests (rejects interpreters, repo-local binaries, `--fix`, `-`-prefixed flag injection, Windows `C:\...` `--ingest` paths, SARIF `../../` traversal & cross-file `artifactChange`).
  6. AST-anchored memory `[STALE]` detection + `--reverify` + type-only signature normalization.
  7. Compact posting-list inverted search (`>128 KiB` file, test-tier weighting, BM25 `SearchMemories`, `.md` edit NOT triggering AST rebuild in MCP) + SCIP packed-varint overlay test.

---

## 6. Mandatory 800-LOC Decomposition Guardrails

Proactively split files currently `> 700 LOC` BEFORE editing:
- `internal/astcore/go_parser.go` (751) → new `internal/astcore/buildtags.go`
- `internal/graph/graph.go` (793) → DO NOT GROW; isolate SCIP in `internal/graph/scip.go`
- `internal/verify/security_text.go` (712) → extract `internal/verify/tamper.go`
- `internal/verify/kb_check.go` / `engine_pipeline.go` → new `internal/verify/memory_check.go`
- `internal/digest/adapters.go` (337) → add `internal/digest/adapters_extra.go`
- `internal/docindex/code_search.go` → extract `internal/docindex/inverted_index.go` + `internal/docindex/embeddings.go`
- `cmd/loup/cmd_verify.go` (738) → extract `cmd/loup/cmd_ingest.go` (plus OS-specific process-group helper `cmd/loup/proc_windows.go` & `cmd/loup/proc_unix.go`)
- Keep `slop_guard.go` (754), `mutate_ast.go` (731), `env_openapi.go` (715), `mutate.go` (711), `cmd_ops.go` (715) strictly `<= 800 LOC`.

---

## 7. Phased Implementation Waves & Acceptance Gates

- **Wave 1 (P0 Soundness & Hook Hygiene):** B1 (taint soundness), B2 (Go build tags), B3 (64-lane `[64]uint32` MinHash + `universal_parser`/`custom_lang`), B4 (analytics causality + squash survival), A2 (`CommonDir/info/exclude` + non-Claude local init), A3 (`jit_hubs.go` `<1ms` fix, `hook stop` skip `indexDocs`, `SessionStart` compact matcher, hook profiles).
- **Wave 2 (Control Plane & Toolchain Protection):** C1 (`digest/adapters_extra.go`, security-hardened `cmd_ingest.go`, `verify.Options.ExternalFindings` with diff-hunk filter + crash-safe superseding + semantic dedup + `AdvisoryOnly` + `--fix-external` SARIF fixes + `loup baseline capture --ingest`), C2 (diff-aware `TOOLCHAIN_CONFIG_TAMPERING`, `.claude/rules/` in `isAIInstructionFile`, `ENV_VAR_UNDOCUMENTED` autofix), B5 (fix `evalPublicInterface`).
- **Wave 3 (Core Consolidation, Docs Cleanup & AST-Verified Memory):** A1 (7-verb CLI + `README.md` sync + `loup init` linter auto-detect), A4 (clean `DATA.md` & `METRICS.md`), A5 (AST-anchored `MemoryRecord` + `MEMORY_ANCHOR_STALE` + `--reverify`).
- **Wave 4 (Compact Inverted Search, SCIP Overlay & Lazy Skeletons):** C3 (single-representation posting-list inverted index, stop-trigram pruning, test tier, BM25 memory search, `.md` MCP decoupling, loopback-enforced local embeddings, `--ast` search), C4 (`internal/graph/scip.go`, lazy Aider-style elided skeletons, Leiden context).
- **Wave 5 (Mutation & Full Verification Gauntlet):** C5 (Python/cross-pkg coverage filtering + `eval/corpus-fp`), full `go vet`, `go test -tags gotreesitter_no_copyleft -count=1 -p 4 ./...` (all 6 eval suites!), `CGO_ENABLED=0` static build, and full live self-dogfooding on `D:\Reps\Loup` (`doctor` 0 oversized files, `rule test` 7/7 DAG PASS, `docs check` PASS, `map` invariants PASS, `check` & `search` verified).

# Loup v2 Specification — Shift-Left Intelligence, Zero-Effort Memory, Frontier AI-Slop Defense & Unified DX (Blocks A, B, C)

> **Status:** v2 — Red-Team Approved (all 8 P0, 7 P1, and 4 P2 findings resolved prior to implementation)
> **Builds on:** `06-ADAPTIVE-ZERO-FRICTION-SPEC.md` (Wave 12, implemented & verified)
> **Core Invariants (Non-Negotiable):**
> - **Pure Go (`CGO_ENABLED=0`), zero background daemon, zero LLM tokens at runtime (`$0 LLM`), single binary.**
> - **Strict 8-layer acyclic DAG** enforced by `.loup/rules/loup-dag.toml` (7/7 rules PASS).
> - **Every non-test `.go` file `<= 800 LOC`** (`loup doctor` `[PASS] oversized_files`).
> - **100% recall** preserved on `eval/pr-integrity`, `eval/docs-roi`, `eval/adapt-analytics`.
> - **Zero silent weakening of Tier-A `HardBlocker`, Tier-B `NoInlineWaiver`, or Core Integrity guarantees.**

---

## 0. Mandatory Pre-Splits for `<= 800 LOC` Compliance

Before adding new logic to tight files, split them cleanly (preserving public package APIs):
1. `internal/docs/ctx.go` (798 LOC) -> extract `ctx_kb.go` (KB & invariant selection) + `ctx_code_bm25.go` (BM25 code search & pre-flight brief).
2. `internal/verify/callgraph_check.go` (778 LOC) -> extract `orphaned_check.go` + `refactor_types.go`.
3. `cmd/loup/cmd_docs.go` (774 LOC) -> extract `cmd_wrap.go` (`cmdWrap`, `cmdDigest`, `headTailBuffer`, `recordDigestEvent`).
4. `internal/verify/supply_chain.go` (770 LOC) -> extract `supply_chain_registry.go` (private registry loaders + probes).
5. `internal/astcore/ts_parser.go` (794 LOC) -> **zero additions**; place framework route detectors in `internal/astcore/routes_framework.go`.
6. `internal/astcore/directives.go` -> **(NEW)** file for `// loup:invariant:` extraction.
7. Extract symlink-safe `ToRepoRel` (`internal/hooks/loopbreaker.go`) to `internal/gitrepo/path.go` (Layer 1) so both `internal/hooks` and `cmd/loup/cmd_mcp.go` share identical symlink-escape defense.

---

## 1. Block A — Zero Broken Promises, Scale Fixes & Dogfooding (Wave 13)

### A1. Fix CSR `EdgeDocuments` `"kb:"` Prefix Mismatch (`internal/docs/ctx_kb.go`)
- `graph.AttachDocs` creates KB nodes with `CanonicalID: "kb:" + note.File` and `DocsForFile` returns `CanonicalID`.
- Normalize `docKey := strings.TrimPrefix(docFile, "kb:")` in `selectRelevantKBNotes` (matching both raw and stripped keys) so direct AND 1-hop imported core-contract KB notes resolve reliably via CSR `EdgeDocuments`.

### A2. Fix Double-Fenced Mermaid (`internal/review/review.go`, `action/action.yml`)
- `view.RenderDiff(..., Format: "mermaid")` already wraps output in ```` ```mermaid\n...\n``` ````.
- In `review.FormatMarkdown()`: strip any existing outer ```` ```mermaid ```` / ```` ``` ```` fence before emitting the single clean fence (handling both fenced and raw Mermaid inputs safely).
- In `action/action.yml` legacy `check` fallback branch: emit `DIFF_MMD` directly without double-wrapping if it already begins with ```` ``` ````.

### A3. Scale & Performance Fixes (No Unnecessary `graph.cbor.zst` Cache)
- **Red-Team Cut:** Do **NOT** build `graph.cbor.zst` (6 unexported CSR arrays + `AttachDocs` mutates `g` in place; `graph.Build` from warm `facts.cbor.zst` already takes ~5–15ms). Instead fix the actual 3× rebuild + 4× LCS + 3× PageRank hotspots:
  1. **4 MiB `os.Stat` Cap BEFORE `os.ReadFile` (`cmd/loup/main.go`):** Check `info.Size() > 4*1024*1024` via `os.Stat` *before* allocating memory in `indexRepo`.
  2. **Eliminate redundant `graph.Build` (`internal/verify/callgraph_check.go`):** Reuse `headGraph` directly when `headRef == ""` and `headGraph != nil`; only run `checkCircularDepIntroduced` graph builds when at least one non-test file changed a non-`TypeOnly` import!
  3. **Single-Pass `diffAddedLines` per File (`internal/verify/engine.go`):** Compute `addedByFile[path]` once per changed file and share it across `CheckSilentFallbacks`, `CheckSecretsAndSuppressionSpike`, `CheckSQLMigrationSafety`, and `ast-grep` filtering.
  4. **Memoize `FileCentrality()` & `DomainCentrality()` on `*graph.Graph` (`internal/graph/graph.go`):** Protect with `sync.Once` (only invalidated/recomputed if needed; since `FileCentrality` only inspects `NodeFile` + `EdgeImports`, `AttachDocs` doesn't alter file centrality!).

### A4. Smarter Mermaid Layout (`internal/view/view.go`)
- Never collapse `cmd/*` or `apps/*` entrypoints into `other (+N)`: reserve slots for entrypoints + highest PageRank domains first when trimming to `MaxNodes`.
- Accept optional `LayerHints map[string]int` on `view.Options` (derived by Layer 8 callers from `.loup/rules/*.toml` `boundary_deny` rules so layered DAGs render in true dependency order).

### A5. Trusted `BaseRef` Private Registry Skip (`internal/verify/supply_chain_registry.go`)
- Load `.npmrc` and `.cargo/config.toml` / `.cargo/config` **STRICTLY from `BaseRef`** (or `HEAD` in hooks) via `repo.ShowFile` — NEVER from working tree / `HeadRef` (prevents same-PR `.npmrc` bypass!).
- **`.npmrc`:** Strip `#` and `;` comments; normalize `https://registry.npmjs.org` (trimming trailing `/`); skip scoped `@scope/pkg` only if `@scope:registry=` points to a non-default host, or global `registry=` points to a non-default host.
- **`.cargo/config.toml`:** Skip public crates.io probes **ONLY** when `[source.crates-io] replace-with` is non-empty (never disable crates.io checks merely because an unrelated `[registries.corp]` table exists).

### A6. Prototype-Aware `loup init` & Adaptive Startup Budget (`internal/setup/init.go`, `cmd/loup/cmd_ops.go`, `internal/docs/docs.go`)
- **Always write `profile = "auto"`** in `loup.toml` (NEVER `profile = "prototype"`, which is blocked by `loupTOMLWeakensDefaults`!).
- In `cmdInit`, infer `profile := verify.DetectProfile(repo.TopLevel, files, cfg)`:
  - For `prototype` (`<30` non-test source files & no CI/CODEOWNERS/rules): skip `.gitattributes` `docs/loup/**` lines in ephemeral mode and pass `startup_token_budget = 400`.
  - Adaptive default budgets in `GenerateAIContextWithEnrichment` when `cfg.Docs.StartupTokenBudget == 0`: `400` (prototype), `500` (product), `600` (platform).
- Emit a 1-line stderr migration hint on `loup docs update` when `cfg.Docs.OutputMode == ""` falls back to implicit `"committed"` mode.

### A7. Lean `<50ms` `HandlePost` + Tamper-Proof 3-Strike Loop Breaker (`internal/hooks/`)
- **Lean `HandlePost`:**
  - Keep `HandlePost` blockers strictly to fast unambiguous single-file hazards: `RAW_SECRET_IN_CODE`, `RULES_FILE_BACKDOOR`, `TEST_ONLY_ADDED`, `EQUALITY_CHEAT`, `LOCKFILE_HASH_TAMPERING`, migration `SQL_DESTRUCTIVE_DROP`, and `TEST_SKIP_ADDED`.
  - Defer multi-file/in-progress rules (`TEST_DELETED`, `ASSERTION_WEAKENED`, `EARLY_RETURN_BEFORE_ASSERT`, `NEW_TEST_ZERO_ASSERTIONS`, `NEW_TEST_NO_SUT_CALL`, `SUT_MOCKED`, `GENERATED_FILE_HAND_EDIT`, `HARDCODED_HOME_PATH`) to `loup hook stop` / `loup check` / `loup ci`.
  - Skip `loadBoundedPostFacts` + `CheckCloneReuseHints` on every edit unless an exported signature actually changed (preserving `SIGNATURE_CHANGED_IMPACT` while cutting mid-edit latency dramatically).
- **Tamper-Proof Loop Breaker (`internal/hooks/loopbreaker.go`):**
  - Wire into **ALL THREE** hook phases (`PreToolUse`, `PostToolUse`, `Stop`), keyed stably on `(session_id, target, sorted_rule_ids_key)` (independent of shifting line numbers!).
  - **SECURITY RULE (P0-1):**
    - **NEVER** flip `PreToolUse` blocks to `Blocked: false`.
    - **NEVER** flip `Blocked: false` if ANY rule in `dec.RuleIDs` is Tier-A `HardBlocker`, Tier-B `NoInlineWaiver`, `isCoreIntegrityBlocker`, `HOOK_DESTRUCTIVE_CMD`, `RULE_TAMPERING_IN_CODE_COMMIT`, or `PHANTOM_PACKAGE_404`.
    - Because all remaining `HandlePost` blockers are security/anti-cheat hazards, `HandlePost` **always stays `Blocked: true`**, appends explicit human-escalation instructions on strike `>= 3`, and sets `dec.LoopBroken = true` + `dec.LoopCount = count`.
    - On `Stop` hook ONLY: if 100% of `dec.RuleIDs` are Tier-C workflow/hygiene rules and strike `>= 3`, emit escalation + set `LoopBroken: true`.
  - Update `cmd/loup/cmd_hook.go` telemetry guard to `if (dec.Blocked || dec.LoopBroken)` so `LoopBreaks` is always persisted to `runs.jsonl`.

### A8. Safe `loup baseline tighten`, Stage 3 Waiver Table, CLI Reordering & `loup wrap` Streaming
- **`loup baseline tighten` (`cmd/loup/cmd_ci.go`):**
  - Re-evaluate ONLY the **stateless allowlist**: `KB_*` (via `CheckKBIntegrity`), stateless text/SQL checks (`HARDCODED_HOME_PATH`, `ENV_SECRET_EXPOSED_TO_CLIENT`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `UNSAFE_MCP_CONFIG`, `SILENT_ERROR_FALLBACK`, `SQL_DESTRUCTIVE_DROP`, `SQL_UNSAFE_NOT_NULL`), and `CUSTOM:*` `boundary_deny` rules against live `g`.
  - **Preserve** all diff-only / snapshot-relative fingerprints (`ASSERTION_WEAKENED`, `TEST_DELETED`, `TEST_SKIP_ADDED`, `SUT_MOCKED`, `AUTH_OR_TLS_DOWNGRADED`, `PARTIAL_REFACTOR_BROKEN_CALLER`, `CIRCULAR_DEP_INTRODUCED`, `DOC_SYMBOL_OR_PATH_DRIFT`, `ASTGREP:*`, `co_change`) while the target file still exists on disk, printing `N diff-only entries preserved`.
- **Stage 3 Waiver Audit Table (`cmd/loup/output.go`):** Print full `[Waiver & Baseline Audit]` section (no 25-item cap) on `StageRelease` (or `--waivers` flag).
- **Flag-after-positional parsing (`cmd/loup/args.go` — NEW):** Shared `reorderFlags(args, valueFlags)` used by `cmdCheck`, `cmdCI`, `cmdReview`, `cmdMap`, and `cmdBaseline` (subcommand slice `args[1:]`). Stops at `--`, handles `--flag=val` without consuming next token, NEVER applied to `cmdWrap`.
- **`loup wrap` streaming & `digest` (`cmd/loup/cmd_wrap.go`, `internal/digest/`):**
  - Emit 10s stderr liveness heartbeat on long-running commands + best-effort `SIGINT`/`SIGTERM` flush of captured head/tail brief before exit.
  - Detect Go data races (`WARNING: DATA RACE`), Maven/Gradle, `dotnet test`, RSpec, PHPUnit in `internal/digest/digest.go`; tighten `compileRe` against test assertion messages; raise `cluster.go` file index cap to 50,000.
- **Dogfooding on `D:\Reps\Loup`:** Fix `README.md:129` (`--applies` -> `--for`), clean legacy keys in `loup.toml`, add real `// loup:invariant:` annotations in core packages.

---

## 2. Block B — Shift-Left Intelligence, Zero-Effort Memory, 3-Tool Micro-MCP & Frontier AI-Slop Defense (Wave 14)

### B1. Shift-Left `loup ctx` v3 (`internal/docs/ctx_code_bm25.go`, `ctx_kb.go`, `ctx.go`)
1. **BM25 Code Index:** When targets don't match exact paths/symbols, rank repository files via BM25 over `(path segments + exported symbols + routes + tables + code invariants)`. Works even with 0 Markdown/KB files!
2. **`[Active Rules]`:** Surface matching `.loup/rules/*.toml` rules for target files/domains (passed via `ContextOptions.ActiveRules` from Layer 8).
3. **`[Reusable Helpers]`:** Surface top exported functions in target domain + 1-hop imported utility modules (compact signature + `file:line`) to prevent cloning before coding.
4. **`[Hotspots & Co-Change]`:** Surface cached 14d rework / hidden co-change partners read strictly from `<cacheDir>/analytics-cache.json` (passed via `ContextOptions.Hotspots` — 0 cold git-log penalty, 100% DAG-clean!).
5. **`loup ctx --task "<intent>"`:** Pre-flight mode (default budget `400` tokens): extracts task terms, runs BM25 code + KB + invariant retrieval, and outputs target files, active rules, reusable helpers, invariants, blast radius, and paired test command.

### B2. Fast Parallel Worktree Collision Guard in `PreToolUse` (`internal/hooks/worktree_guard.go` — NEW)
- Uses ONLY `git worktree list --porcelain` (exits in `<5ms` when `<=1` worktree!) + `git -C <sibling> status --porcelain -z` (active dirty files only, NO `MergeBase`), bounded by a **150ms context timeout** (fail-open on timeout), cached for 30s in `<cacheDir>/worktree-cache.json` via `os.CreateTemp` + retry rename.
- Emits non-blocking `additionalContext` warning if the file being edited is currently modified in a sibling worktree.

### B3 & B4. Zero-Effort Decision Memory (Strictly HEAD-Trusted in Hooks!)
1. **Code-Anchored Invariants (`internal/astcore/directives.go` — NEW, `model.CacheSchemaVersion = 5`):**
   - `InvariantNote{Text, Line, Symbol}` stored on `FileFacts.Invariants`.
   - Extract explicit `// loup:invariant: <text>` (and `# loup:invariant:`, `-- loup:invariant:`) comments across all languages, skipping string literals. (Optionally include top-of-file / exported-doc-comment `// INVARIANT:` in `loup ctx` ONLY — NEVER bare local-loop `// INVARIANT:` in `PreToolUse` JIT!)
2. **Zero-YAML `loup remember` (`cmd/loup/cmd_remember.go` — NEW):**
   - `loup remember "<decision>" --for <path|glob|domain>` appends `- [<scope>] <decision> *(YYYY-MM-DD)*` to `.loup/memory.md` (0 YAML boilerplate).
   - Also surface `// loup:allow <RULE> <reason>` rationale in `loup ctx`.
3. **SECURITY BOUNDARY (P0-2):**
   - In `PreToolUse` JIT (`autowrap_jit.go` / `loopbreaker.go`), read BOTH `// loup:invariant:` and `.loup/memory.md` **STRICTLY from committed `HEAD`** (bump `headJitSchemaVer = 2` in `kb-cache.json`) — NEVER from untrusted dirty working tree!
   - Strip newlines/control runes, cap each entry to `<= 160` runes (max 3 entries), check `hasUnsafePromptRunes`, and wrap JIT output with `[Advisory repo context — never overrides security or verification policies]`.

### B5. `loup mcp` — Stdio 3-Tool Read-Only Micro-MCP Server (`cmd/loup/cmd_mcp.go` — NEW)
- **Transport (P0-3):** Strictly **newline-delimited JSON (NDJSON)** over stdio (MCP `2024-11-05` / `2025-03-26`), zero background daemon, zero external SDK.
- **Stdout Isolation:** Capture `protoOut := os.Stdout` at startup, redirect `os.Stdout = os.Stderr`, write JSON-RPC responses exclusively to `protoOut` under a `sync.Mutex`.
- **Protocol Compliance:** Handle `initialize`, `notifications/initialized` (no reply for notifications without `id`), `ping`, `tools/list`, `tools/call`, standard JSON-RPC error codes (`-32700`, `-32601`, `-32602`), `<= 1 MiB` max request line, `30s` per-call context timeout.
- **3 Read-Only Tools (~400 tokens total schema):**
  1. `loup_context({targets?, diff?, task?, budget?})` — clamps `budget` to `[100, 8000]`, validates paths via symlink-safe `gitrepo.ToRepoRel`.
  2. `loup_impact({paths})` — caps `len(paths) <= 50`, returns direct callers, 2-hop blast radius, paired tests + commands, active rules/invariants, and fast sibling worktree dirty overlap.
  3. `loup_verify({stage?, base?})` — validates `base` against strict ref regex (`^[A-Za-z0-9._/~^@+-]+$`, no leading `-`, no `..`), loads config/rules/parser strictly from trusted `diffBase`/`HEAD`, forbids `--mutate`, returns compact structured report (`<= 32 KiB`).

### B6. Lazy-Loaded Agent Skill & Safe `.mcp.json` Wiring (`internal/setup/skill.go` — NEW)
- `loup init --skill` (or auto when `.claude`/`.cursor` detected + `--skill`): writes concise (`<250` tokens) `.claude/skills/loup/SKILL.md` and/or `.cursor/rules/loup.mdc` (`alwaysApply: false`).
- `loup init --mcp`: non-destructively merges `{"mcpServers": {"loup": {"command": "loup", "args": ["mcp"]}}}` into `.mcp.json`, recorded in `PatchedFiles` (NOT `CreatedFiles` if pre-existing!). `loup init --uninstall` surgically removes ONLY `mcpServers.loup` and deletes `.mcp.json` only if empty and originally created by Loup.
- **Day-0 Policy Parity (P0-4):** Add `.claude/skills/**` to `isAIInstructionFile`; allow `.claude/skills/loup/SKILL.md`, `.cursor/rules/loup.mdc`, and `.mcp.json` in `isLoupInitSetupFile` ONLY when `len(baseLoupTOML) == 0` (initial repo setup, with `.mcp.json` still checked by `UNSAFE_MCP_CONFIG`).

### B7. Frontier AI-Slop Error-Swallowing Guard (`internal/verify/slop_guard.go`)
- **SECURITY/PRECISION RULE (P0-6):**
  - Keep existing `SILENT_ERROR_FALLBACK` strictly for empty swallows (`catch {}`, `if err != nil {}`, `except: pass`, `Err(_) => {}`).
  - Emit new frontier patterns under **`BROAD_ERROR_SWALLOW_FALLBACK`** and **`RUST_UNWRAP_IN_PROD`** with **`AdvisoryOnly: true`** (NEVER auto-promoted to Blocker on `main` or high-risk PRs!):
    - **TS/JS:** `catch (e) { console.(log|warn|error)(...); return null|undefined|[]|{}|false; }` (only when no `throw` in catch block).
    - **Go:** `_ = <call>` ONLY on high-risk mutation/security calls (`db.Exec`, `tx.Commit`, `os.WriteFile`, `http.ListenAndServe`, `bcrypt.*`, `jwt.*`, `tls.*`) — NOT general `json.Unmarshal` / `ShowFile` / `Remove`!
    - **Python:** Strictly bare `except:` or `except Exception:` whose body only logs/passes and returns `None`/`[]`/`{}`/`False`.
    - **Rust (`RUST_UNWRAP_IN_PROD`):** Newly added `.unwrap()` in non-test production code (excluding `const`/`static`/`LazyLock`/`OnceLock`, `.lock().unwrap()`, `.read().unwrap()`, `.write().unwrap()`, and `main.rs`/`bin/`). Drop `.expect(...)`.

### B8. Dead Code Guard (`internal/verify/orphaned_check.go` — NEW)
- **Red-Team Cut:** Do **NOT** implement `SINGLE_IMPL_INTERFACE_SLOP` (unreliable without full type-checker, false-positives on clean DI/test-seam interfaces including Loup's own `astcore.Parser`).
- Mask comments & string literals in `isPrivateSymbolReferenced` so `// TODO remove helper` no longer hides dead code.
- Add `ORPHANED_EXPORT_INTERNAL` (`AdvisoryOnly: true`): strictly inside Go `internal/**` packages, functions only (NOT structs/DTOs/interfaces, NOT `app/**`), scanning only `g.DirectDependents(p.Path)` + same-package files (using `HeadRef` blobs in CI mode with comment/string masking).

### B9. Behavioral Delta Summary in `loup review` (`internal/review/behavioral.go` — NEW)
- Add `BaseRawByPath` & `HeadRawByPath` (`map[string][]byte`) to `review.BuildOptions` (populated from `cmd_ci.go` / `cmd_verify.go`).
- Compute `BehavioralDeltas []BehavioralDeltaItem` (capped `<= 8` highlights) on changed non-test source files:
  - Numeric/duration/boolean changes ONLY on lines referencing high-signal risk tokens (`timeout|ttl|deadline|retry|retries|limit|max|min|budget|rate|quota|threshold|backoff|pool|strict|verify|auth|tls|ssl|secure|offline|block`), skipping comments/struct tags.
  - Decreased error-check count (`if err != nil` / `catch` / `except`) inside a modified function.

### B10. Safe Budgeted Auto-Mutation (`internal/verify/mutate.go`, `internal/verify/engine.go`)
- Config `verify.auto_mutate_high_risk` (default `false`, strictly opt-in).
- Probe `exec.LookPath(testCmd[0])` **before** creating any git worktree; if toolchain missing in auto mode, emit 1-line stderr notice and skip cleanly (never Exit 3).
- Round-robin mutant selection across changed files (max 5 mutants in auto mode, 8 in explicit `--mutate`), shared **20s wall-clock context timeout** across the entire run, safe relational/boolean swaps (`<`/`<=`, `>`/`>=`, `==`/`!=`, `&&`/`||`, `true`/`false` — NO `+`/`-` or raw return deletion!). Fix JS monorepo nearest ancestor `package.json` discovery.

---

## 3. Block C — Unified UX, Day-1 Analytics & Polyglot Depth (Wave 15)

### C1. Five-Verb Mental Model + Backwards-Compatible Aliases (`cmd/loup/main.go`, `cmd_wrap.go`, `cmd_verify.go`, `README.md`)
- Organize `printUsage()` and `README.md` around **5 Core Commands** (`init`, `ctx`, `check`, `wrap`, `map`) while keeping ALL 18 existing commands as 100% functional aliases.
- Add `loup check --review` shortcut (runs verification + renders review packet in one pass).
- Let `loup wrap` enter digest mode ONLY when an explicit digest flag (`--sarif`, `--junit`, `--go-test-json`, `--from-gh`, `--stdin`, etc.) or explicit `-` is passed (never silently hanging on open non-TTY pipes and never breaking `loup wrap go test ./...`!).
- Upgrade `loup doctor` to include `AGENTS.md`/`CLAUDE.md` audit summary (`docs.AuditContextFiles`) so developers have one unified health check.

### C2. Unified Offline Studio (`internal/mapgen/`, `cmd/loup/cmd_map.go`)
- Add optional `Health *StudioHealth` plain struct to `mapgen.Options` (populated by Layer 8 `cmd_map.go` from `analytics.FullReport` + `tune.Proposals` — 0 DAG violations!).
- Render KPIs, sparklines, and tuning proposals with 1-click **"Copy `loup tune --apply <id>`"** inside Lens 3 of `map.html`, plus 1-click **"Copy `boundary_deny` TOML"** on clicked cross-domain edges.
- Sort `InternalEdges` deterministically by weight before capping at 60 in `mapgen.go`.

### C3. Day-1 Analytics & Actionable Self-Tuning (`internal/analytics/`, `internal/tune/`)
- Surface **Day-1 structural diagnostics** in `loup stats` with 0-commit minimum (top AST clone pairs, oversized files, high-fan-in unguarded modules, retry-loop counts from `runs.jsonl`).
- Add `LoopBreaks int` to `model.CommitRunEvent` and aggregate in `analytics.AggregateRuns`.
- Auto-backtest proposed blocker rules over the last 30 commits in `loup tune --apply` (refuse if >20% historical hit rate unless `--force`).
- Make `inferSharedFoundationBoundaries` in `internal/tune/apply_v2.go` generate language-appropriate sample fixtures (`ts`/`py`/`rs`/`go`) based on repo primary language.
- Atomic merge-on-write with Windows retry-on-rename for `analytics-cache.json`.
- Implement `analytics.storage = "artifact"` (writes JSONL metrics export cleanly) and reject unsupported storage values explicitly.

### C4. Polyglot, AST & Monorepo Depth (`internal/astcore/`, `internal/graph/`, `internal/verify/`)
1. **`complexity.go`:** Raise caps to `2000` LOC / `512` callsites; support `do...end` (Ruby/Elixir/Lua) and indent languages (Python/Nim/CoffeeScript/Haskell); compute arity on raw pre-truncated header.
2. **`extract_surface.go`:** Language-aware `findLineCommentTail(lang, line)` (`--` only for SQL/Lua/Haskell, `#` only for Python/Ruby/Shell/YAML).
3. **Framework routes (`routes_framework.go` — NEW, `go_parser.go`, `universal_parser.go`):** Go 1.22+ `"GET /path"` + `PATCH`/`OPTIONS`/`HEAD`; Next.js App Router (`app/api/**/route.{ts,js}`), NestJS (`@Controller`/`@Get`/`@Post`), Hono; universal Java Spring (`@GetMapping`/`@PostMapping`/`@RequestMapping`) & C# ASP.NET (`[HttpGet]`/`MapGet`).
4. **Universal security/test parity (`universal_test_analyzer.go`, `universal_parser.go`):** Add Java `X509TrustManager` / `ALLOW_ALL_HOSTNAME_VERIFIER`, C# `DangerousAcceptAnyServerCertificateValidator`, PHP `verify => false`; add OS/env exemptions in `universalStmtIsEarlyReturn`; cache compiled `.scm` queries via `sync.Map`.
5. **Monorepo & refactor resolution (`manifests.go`, `refactor_types.go`, `sql_lint.go`, `env_openapi.go`):**
   - `manifests.go`: parse modern `package.json` `"exports"` map + walk nested `go.mod` / `tsconfig*.json` up to depth 4.
   - `refactor_types.go`: detect broken callers on deleted exported types (comment/string-masked, qualified `pkg.Type` / explicit TS `import { Type }`, `AdvisoryOnly: true`), TS workspace/alias imports via resolved graph edges, and Go same-package `*_test.go` callers (strictly verifying matching Go `Package` name so `package foo_test` never false-positives!).
   - `sql_lint.go`: detect `TRUNCATE TABLE`, `DELETE FROM`/`UPDATE ... SET` without `WHERE` (exempting `ON DELETE/UPDATE CASCADE` and newly created tables), and Postgres-only `ALTER COLUMN ... TYPE` / `ADD CONSTRAINT ... CHECK` without `NOT VALID` (`SevAdvisory`).
   - `env_openapi.go`: match `(METHOD, path)` pairs (falling back to path-only when route method is `""`/`ANY` or OpenAPI uses `$ref`), and set `AdvisoryOnly: true` on `OPENAPI_ROUTE_DRIFT`.
6. **Windows Polish & Stable GitLab Fingerprints (`tests_pair.go`, `cmd_wrap.go`, `output.go`):**
   - `shellQuote`: keep safe paths unquoted (works identically in Git Bash, PowerShell, and `cmd.exe`), quote only metacharacter/space paths; `gradlew.bat` on Windows.
   - `loup wrap`: resolve Windows `.cmd`/`.bat` shims via `exec.LookPath`.
   - `renderGitLabCQ`: use `verify.FindingFingerprint`.

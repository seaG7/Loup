# Spec 11: Market Readiness, Zero-Regression AI Harness & CI Control Plane Upgrade

**Status:** Architectural Specification (Red-Team Hardened, Pre-Implementation, Paired with Spec 12)
**Scope:** Eliminates every zero-regression and context-bloat self-contradiction in Loup, proves measurable ROI with a Net-Token Balance Sheet and real-OSS benchmarks, fixes concrete CI pipeline defects, and upgrades `loup ci` into a deterministic, multi-sink, agent-actionable Verification Control Plane — while establishing frozen extension seams for **Spec 12 (Anti-AI-Slop Gate & Design Anchor)**.
**Non-Negotiable Constraints:**
- Pure Go (`CGO_ENABLED=0`), Apache-2.0 (`-tags gotreesitter_no_copyleft`), zero daemons, zero CDNs, `$0 LLM` core.
- Strict compliance with the 8-layer package DAG in `.loup/rules/loup-dag.toml`.
- Config schema stays `version = 1` (100% backward-compatible with existing `loup.toml`).
- **Zero-Regression Guarantee:** Loup MUST NOT degrade AI solve rate, inflate baseline prompt tokens, or slow down inner-loop editing on any repository (from 10-file prototypes to 10k-file monorepos).

---

## 0. Cross-Spec Architecture & Integration Seam Contract (Spec 11 -> Spec 12)

Spec 11 and Spec 12 are two sequential, tightly coupled delivery phases that together yield the complete production product. **Spec 11 MUST be implemented before Spec 12.**

To prevent rework, schema drift, or merge conflicts when implementing Spec 12 on top of Spec 11, Spec 11 establishes six **frozen extension seams**:

| Seam ID | Package / File | Established in Spec 11 | Consumed by Spec 12 |
|---|---|---|---|
| **S1: Config Schema & Anti-Tampering** | `internal/config/config.go`, `internal/verify/tamper.go` | Adds `VerifyConfig` PR-hygiene fields (`MaxBehavioralLOC int`, `MaxDomainsPerPR int`, `MaxWaiversPerPR *int`) and `HooksConfig` (`JITHeuristics bool`, `StopTimeoutMs int`). Reserves additive optional fields `VerifyConfig.Packs []string`, `VerifyConfig.DesignSystemPath string` (validated with `validateRepoRelDir`), `HooksConfig.JITDesignCapsule *bool`. Registers **all** new policy/hook fields in `loupTOMLPolicyFieldsChanged()` and weakens checks in `loupTOMLWeakensDefaults()` so no PR can poison `loup.toml` silently. Allows UX-only local overrides (`hooks.jit_heuristics`, `hooks.stop_timeout_ms` clamped `[50, 5000]`, `hooks.jit_design_capsule`) in `ApplyLocalOverrides` (`local.toml`). | Activates `packs` (`ui-slop`, `copy-slop`, `code-slop-strict`), `design_system_path`, and `jit_design_capsule` with zero schema migration or tampering gaps. |
| **S2: Telemetry Balance Sheet & Hook Decision** | `internal/model/model.go`, `internal/hooks/hooks.go`, `internal/analytics/`, `cmd/loup/cmd_hook.go` | Adds `TokensInjectedEst int` and `HookDurationMs int` to `model.CommitRunEvent` (schema v1 additive `omitzero`). Adds `TokensInjectedEst int` to `hooks.Decision`. Returns `headSHA` from `openRepoTrustedFromHead` (zero duplicate `git rev-parse`). Logs non-blocking JIT injection events with `Passed: true, HookBlocked: 0`. Computes Net-Token Balance (`Saved - Injected`) in `loup stats --gain`. | Design System Capsule JIT injection populates `Decision.TokensInjectedEst`, proving anti-slop never regresses net token ROI. |
| **S3: 0-Token-Silent JIT Pipeline & Dedicated Slot** | `internal/hooks/autowrap_jit.go`, `lifecycle.go` | Refactors `buildPreEditJITContext` into ordered explicit-only contributors (`Rules`, `CodeInvariants`, `Memory`, `KBNotes`) under a 250-token cap + per-(session, path) dedup marker (`hook-seen-<sessHash>-*.mark`). Moves heuristic `[hub]`/`[health]`/`[co-change]` behind `hooks.jit_heuristics = false`. Reserves a **separate once-per-session budget slot** (up to 880 chars / ~220 tok) for Design Capsule so KB/rules never clip it while stamping its marker. | Plugs `DesignCapsule` into the dedicated once-per-session slot gated strictly to UI files + discovered design tokens + `hook-seen-<sessHash>-design-<headSHA[:12]>.mark` (auto-reset on `PreCompact`, auto-cleaned by TTL & `Uninstall`). |
| **S4: Single-Pass Verify, Overlay & `StageDraftPR`** | `internal/verify/engine.go`, `engine_pipeline.go`, `stage.go` | Fixes `evalGraph` overlay in `AssessDiffRisk` and mutation runner; adds `StageDraftPR` (never runs `promoteStrict`, downgrades workflow/hygiene blockers, sets `AdvisoryOnly` on `UNUSED_LOUP_ALLOW`); checks `StageRelease`/`StageMergeQueue` before `StageDraftPR`; keeps single-parse `CSTByPath`, `addedLinesByPath`, and `headRawByPath` available to all checks and `rules.EvalContext`. | Layer 2/3/4 Anti-AI-Slop checks and `ui_slop`/`text_slop` rule kinds reuse `CSTByPath`, `addedLinesByPath`, `headRawByPath`, `StageDraftPR`, `.loup/baseline.json`, and `BaseRef` trust loader. |
| **S5: Multi-Sink CI & Agent Fix Packet** | `internal/model/model.go`, `cmd/loup/cmd_ci.go`, `internal/review/` | Introduces canonical `model.AgentFixPacket` (`--format agent`, `--fix-packet-out`), multi-sink artifact flags (`--sarif-out`, `--review-out`, `--receipt-out`), bounded `$GITHUB_STEP_SUMMARY` (<900 KiB), and one shared `emitCISinks(...)` helper covering normal, empty-diff, tampering, and fixture-failure exits. Updates `Finding.Category` doc comment with `pr-hygiene`, `ui-integrity`, `design-drift`, `slop-guard`. | All Spec 12 findings automatically flow into Agent Fix Packet, SARIF, PR comments, Step Summary, and Verification Receipt with zero CI code changes. |
| **S6: Trust Boundary & Canonical Receipt Hash** | `internal/verify/receipt.go`, `internal/verify/trusted.go`, `internal/verify/tamper.go` | Computes `VerificationReceipt.PolicyTreeSHA256` across sorted BaseRef policy files (`loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.{yml,yaml}`, `.loup/languages/*.{toml,scm}`, `.loup/baseline.json`, and optional `DESIGN.md` when present at BaseRef). Reserves `VerificationReceipt.PacksActive []string`. | Spec 12 `ui_slop`/`text_slop` rules, ejected packs, `DESIGN.md` governance, and `verify.packs` inherit full BaseRef trust, tampering defense, and cryptographic receipt coverage. |

---

## 1. Empirical Grounding (Why Zero-Regression Is P0)

Four empirical findings from 2025–2026 define hard product boundaries that experienced engineers inspect before adopting any AI development tool:

1. **ETH Zurich (Gloaguen et al., Feb 2026, *Evaluating AGENTS.md*):** Auto-generated repo overview files reduced task success by ~3%, raised inference cost by >20%, and caused 1.6x–2.5x more tool calls without improving file localization. Only short, human-authored non-inferable tooling and constraint notes improved solve rate (+4%).
2. **ContextBench (Feb 2026):** Heavy retrieval scaffolding yields marginal gains because agents over-fetch and lose precision during utilization.
3. **IFScale (Jaroslawicz et al., Jul 2025):** Instruction adherence decays sharply as simultaneous root-prompt directives grow.
4. **METR RCT (Jul 2025):** Experienced engineers took 19% longer with AI while feeling 20% faster; senior teams reject subjective claims and demand local quantitative proof plus reproducible OSS benchmarks.

---

## 2. Pillar 1: Zero-Regression Product & Onboarding Overhaul

### 2.1 Hard Separation: Human Docs vs. AI Harness

**Current self-contradictions to remove:**
- `README.md` advertises "auto-generated living documentation" linking `.loup/context/REPO_MAP.md`, `docs/loup/OVERVIEW.md`, `ARCHITECTURE.md`, `DATA.md`, and `docs/loup/METRICS.md`.
- Loup's own `loup.toml` sets `output_mode = "committed"` and tracks 4 generated files under `docs/loup/` (including `METRICS.md` full of `0.0%` zeros).
- `loup init` (`cmd/loup/cmd_ops.go`) generates all 4 living docs by default and auto-creates `AGENTS.md` (`internal/setup/init.go`).
- `internal/setup/skill.go` prescribes unconditional *"Before editing: run `loup ctx --task`..."*.

**Target Design:**
1. **Strict Two-Surface Model:**
   - **AI Harness (Always Lean, Zero Auto-Prose):** `loup check`, `loup ci`, `loup wrap`, on-demand `loup ctx`, 6-tool Micro-MCP, and 0-token-silent hooks. Never auto-generates markdown prose for the AI to read.
   - **Human Docs & Architecture Maps (Strictly Opt-In / On-Demand):** `loup map`, `loup docs show <view>`, `loup docs update --out <dir>`. Never generated by default during `loup init`; never committed unless `docs.output_mode = "committed"` is explicitly set.
2. **`loup init` Behavior Changes (`cmd/loup/cmd_ops.go`, `internal/setup/init.go`):**
   - Stop auto-generating `OVERVIEW.md`, `ARCHITECTURE.md`, `DATA.md`, `REPO_MAP.md`, or `METRICS.md` during `loup init`. Only generate when `--with-docs` is explicitly passed (keep `--no-docs` as a deprecated no-op alias for backward compatibility).
   - Stop auto-creating `AGENTS.md` from scratch unless `--write-agents` is explicitly passed. If `AGENTS.md` or `CLAUDE.md` already exists, append ONLY a minimal <=6-line pointer block (idempotent).
   - Keep `config.Default().Docs.OutputMode = ""` so `docs.ResolveOutputMode` preserves backward-compatible migration for existing repos while defaulting fresh repos to `"ephemeral"`, and have `loup init` explicitly write `output_mode = "ephemeral"` in newly generated `loup.toml`.
   - Dogfood cleanliness in Loup's own repo: switch `loup.toml` to `output_mode = "ephemeral"`, delete all 4 tracked generated files under `docs/loup/` (`ARCHITECTURE.md`, `DATA.md`, `METRICS.md`, `OVERVIEW.md`), and untrack `.loup/context/REPO_MAP.md` (keeping it ignored in `.gitignore`).
3. **Conditional Skill Triggers (`internal/setup/skill.go`):**
   - Rewrite generated skill instructions for Claude Code, Codex, Cursor, and OpenCode from unconditional *"Before editing: run `loup ctx`"* to strictly conditional:
     - Call `loup ctx --task "..."` **only** when refactoring exported symbols across files, navigating unfamiliar modules, or estimating high-blast-radius changes. Never call it before trivial single-file edits.
     - Cap each generated skill file at <=220 tokens.

### 2.2 0-Token-Silent `PreToolUse` JIT & Bounded Fail-Open `Stop` Hook

**Target Design:**
1. **`HooksConfig` Additions (`internal/config/config.go`):**
   ```toml
   [hooks]
   profile = "minimal"          # minimal | standard | full
   auto_wrap = false            # opt-in PreToolUse command wrapping
   auto_wrap_allow = false
   jit_context = true           # explicit-only (0 tokens when nothing explicit matches)
   jit_heuristics = false       # NEW: default false! Gates [hub], [health], [co-change] hints
   stop_timeout_ms = 150        # NEW: hard fail-open budget for warm Stop hook (0 => 150ms, clamped [50, 5000])
   # Reserved Seam S1 (wired in Spec 12):
   # jit_design_capsule = true  # auto-active ONLY on UI files in repos with semantic design tokens
   ```
   - `config.Validate()` rejects `stop_timeout_ms < 0` or `stop_timeout_ms > 5000`; `loupTOMLWeakensDefaults()` blocks `stop_timeout_ms > 0 && stop_timeout_ms < 50` (preventing timeout-starvation tampering).
   - `ApplyLocalOverrides` (`local.toml`) permits UX-only overrides of `hooks.jit_heuristics`, `hooks.stop_timeout_ms` (clamped `[50, 5000]`), and `hooks.jit_design_capsule`.
2. **Explicit-Only JIT Contract (`internal/hooks/autowrap_jit.go`, `cmd/loup/cmd_hook.go`):**
   - `buildPreEditJITContext` evaluates explicit contributors in strict priority order:
     1. Matching HEAD/BaseRef `.loup/rules/*.toml` scoped to `relPath` (max 3).
     2. HEAD-trusted `// loup:invariant:` comments in `relPath` (max 3).
     3. Matching `.loup/memory.jsonl` entries (max 3).
     4. Matching active `docs/kb/*.md` / `docs/adr/*.md` notes with explicit `applies_to` or direct path match (max 2).
     5. *(Opt-in ONLY when `cfg.Hooks.JITHeuristics == true`)* `[hub]`, `[health]`, `[co-change]`.
   - Separate once-per-session slot *(Seam S3 — wired in Spec 12)*: Design System Capsule (<=880 chars / ~220 tok, UI files only, marker `hook-seen-<sessHash>-design-<headSHA[:12]>.mark` stamped ONLY when actually emitted).
   - If zero enabled contributors match, return `""` (`0` tokens injected) and stamp the path seen-marker so repeat edits stay <0.2ms.
   - Add `TokensInjectedEst int` to `hooks.Decision`. Return `headSHA` directly from `openRepoTrustedFromHead` (already read from `OpenFast` in <0.5ms, avoiding a `git rev-parse HEAD` fork!).
   - In `cmd/loup/cmd_hook.go`, log telemetry when `dec.Blocked || dec.LoopBroken || dec.TokensInjectedEst > 0`:
     - On non-blocking JIT injection (`!dec.Blocked && !dec.LoopBroken && dec.TokensInjectedEst > 0`): record `Passed: true, HookBlocked: 0, TokensInjectedEst: dec.TokensInjectedEst, HookDurationMs: elapsedMs` (NEVER increment `HookBlocked` or set `Passed: false`!).
3. **Bounded `Stop` Hook Execution (`cmd/loup/cmd_hook.go`, `cmd/loup/main.go`):**
   - Wrap `Stop` hook full-repo `indexRepo()` + `indexDocs()` in `idxCtx, cancel := context.WithTimeout(ctx, budget)` where `budget` is `stop_timeout_ms` (default `150ms` warm; if index cache `.git/loup/index.cbor` is absent on cold start, allow `min(budget*4, 600ms)` once).
   - **Cooperative cancellation inside `indexRepo` (`cmd/loup/main.go`):** Check `ctx.Err()` inside the file-parse worker loop and before `graph.Build` / CBOR cache write — on cancellation, abort cleanly WITHOUT writing a partial cache!
   - **Fail-open diff-only fallback on timeout:** When `idxCtx.Err() != nil`, derive a **fresh** short context (`fallbackCtx, fCancel := context.WithTimeout(ctx, 150*time.Millisecond)`) from the parent `ctx` (never reuse the expired `idxCtx`!) to run diff-only core integrity checks (secrets, anti-cheat, SQL, single-file AST) on changed files and emit a single non-blocking notice on stderr (`loup hook stop: warm index skipped (timeout); run 'loup check' for full graph`).
   - Publish honest latency budgets in `README.md`: `PreToolUse <20ms`, `PostToolUse <35ms`, `Stop <150ms warm (fail-open)`.

### 2.3 Net-Token Balance Sheet, `--explain`, and Zero-Write Day-0 Wedge (`loup docs audit`)

1. **Net-Token Balance Sheet (`internal/model/model.go`, `internal/analytics/`, `cmd/loup/cmd_ops.go`):**
   - Extend `model.CommitRunEvent` with additive fields:
     ```go
     TokensInjectedEst int `json:"tokens_injected,omitzero"` // Estimated tokens injected by JIT / Design Capsule / hooks
     HookDurationMs    int `json:"hook_ms,omitzero"`         // Measured hook wall-clock duration in ms
     ```
   - Standardize on **`loup stats --gain`** (matching the 7-command Core Workflow tier; document prominently in `loup --help` and `README.md`) with `--format text|json|markdown`, reporting:
     - `Tokens Saved` (broken down by `loup wrap` command class + `loup digest` + selective `loup ctx`)
     - `Tokens Injected` (PreToolUse JIT + Design Capsule)
     - `Net Token Delta` (`Saved - Injected`, transparently showing negative sign if net-negative)
     - `Pre-CI Catches` (`HookBlocked`, `LoopBreaks`, `AutofixesApplied`)
     - `Hook Latency` (`p50` / `p95` ms across recorded hook events, rendering `n/a` when 0 hook events exist)
2. **Transparency Flag `--explain` (`cmd/loup/cmd_verify.go`, `cmd/loup/cmd_docs.go`):**
   - `loup check --explain`: prints deterministic decision trace (Stage, Profile, RiskScore breakdown, Policy source BaseRef/WorkingTree, Baseline match count, Adapter superseding, per-finding upgrade/downgrade rationale).
   - `loup ctx --explain`: prints token budget allocation and ranking factors (BM25 score, graph hop distance, edge confidence weight, why each file/symbol/KB note/Design Capsule was included or pruned).
3. **Zero-Write Day-0 Wedge — `loup docs audit` (`internal/docs/audit.go`, `cmd/loup/cmd_docs.go`):**
   - Add a **read-only, zero-write fast path** in `cmdDocs` for `audit`:
     - Does NOT call `indexRepo()` (zero writes to `.git/loup/`; works even outside a git repository!).
     - Scans `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md` directly against filesystem paths and lightweight AST/symbol lookup (<200ms).
     - Emits a crisp scorecard (`Grade A..F`, startup token count vs. 600-tok budget, broken paths, stale symbols, config duplication, ETH Zurich auto-overview prose warnings, and exact recoverable tokens).
4. **Surface-Area Consolidation & README Rewrite (`README.md`, `cmd/loup/main.go`):**
   - Organize `loup --help` into 2 tiers:
     - **Core Workflow (7 commands):** `init`, `check`, `ci`, `ctx`, `wrap`, `map`, `stats`
     - **Advanced / Plumbing:** `review`, `changed`, `rule`, `docs`, `kb`, `remember`, `baseline`, `hook`, `mcp`, `tune`, `wt`, `digest`
   - Rewrite `README.md` top fold:
     - Lead with developer pain and 30-second proof (`loup docs audit`, `loup check`, `loup stats --gain`), not graph-theory acronyms.
     - Clarify the 1 canonical knowledge model (`// loup:invariant:` vs `.loup/rules/*.toml` vs `.loup/memory.jsonl` vs optional `docs/kb/*.md`).
     - Lead Quickstart with prebuilt static binaries (`brew`, `curl | sh`, `irm | iex`, GitHub Releases) before `go install`.

### 2.4 Real-World OSS Benchmark Harness & Binary Packaging

1. **Reproducible OSS Benchmark Suite (`eval/bench_oss_test.go`, `scripts/`, `BENCHMARKS.md`):**
   - Opt-in benchmark suite (`-tags bench_oss`) measuring 4 objective metrics across pinned real OSS repos (small ~200 files, medium ~2k files, large ~10k files):
     1. Cold/warm `indexRepo` p50/p95, `PreToolUse` p95 (<20ms target), `Stop` p95 (<150ms target).
     2. Blocker false-positive rate over 50 real merged commits per repo (target `<1%`).
     3. `loup wrap` token compression ratio on real `go test`, `pytest`, `vitest`, `tsc`, `eslint`, `cargo test` logs.
     4. `loup ctx --task` file recall vs. touched commit files and token savings vs. full-file reads.
   - Generate reproducible `BENCHMARKS.md` recording hardware, pinned commit SHAs, and exact reproduction commands.
2. **Cross-Platform Static Binary Packaging (`.goreleaser.yml`, `scripts/install.sh`, `scripts/install.ps1`):**
   - `CGO_ENABLED=0`, `-tags gotreesitter_no_copyleft -trimpath -ldflags="-s -w"` for `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/{amd64,arm64}` + `checksums.txt`.
   - **Archive naming compatibility (`action/action.yml:99`):** MUST use `name_template: "loup_v{{ .Version }}_{{ .Os }}_{{ .Arch }}"` so `action/action.yml` download URLs match 100%.
   - *(No release tags are cut automatically; maintainer triggers releases explicitly.)*

---

## 3. Pillar 2: CI Control Plane Upgrade (`loup ci` / `internal/verify`)

### 3.1 P0 Bug Fixes in Verification Engine & `loup ci`

1. **Fix `evalGraph` Overlay Leak (`internal/verify/engine.go`):**
   - Pass `evalGraph` (instead of working-tree `opts.Graph`) into BOTH:
     - `graph.AssessDiffRisk(graph.RiskInput{Graph: evalGraph, ...})` (line 543).
     - `RunDiffMutationsWithSummary(..., MutateOptions{Graph: evalGraph, ...})` (line 574).
   - Add regression test verifying dirty working-tree files do not alter `RiskScore` or mutation targets on committed range `A..B`.
2. **Empty-Diff Fast-Path Before `indexRepo` (`cmd/loup/cmd_ci.go`):**
   - Check `len(changes) == 0 && !repoWideIngest && *docsOut == ""` **before** calling `indexRepo()` (currently runs unconditionally at line 135). Even on empty diff, invoke `emitCISinks(...)` so requested `--sarif-out` / `--fix-packet-out` / `--receipt-out` / `$GITHUB_STEP_SUMMARY` pass artifacts exist and downstream CI upload steps never 404.
3. **Unified `emitCISinks(...)` & Bounded `$GITHUB_STEP_SUMMARY` on ALL Exit Paths (`cmd/loup/cmd_ci.go`):**
   - Create one shared helper `emitCISinks(rep, pkt, receipt, sinks)` called on **every** exit path: normal pass/block, empty-diff pass, `RULE_TAMPERING_IN_CODE_COMMIT` early exit, and `rules.RunFixtures` / `rules.RunAstGrepTests` early exits (synthesizing structured `RULE_FIXTURE_FAILED` `model.Finding` entries so SARIF, Agent Fix Packet, Step Summary, and Receipt always contain actionable diagnostics!).
   - Enforce a hard **900 KiB** cap on `$GITHUB_STEP_SUMMARY` (preventing GitHub Actions' 1 MiB step failure) with an explicit truncation notice pointing to JSON/SARIF artifacts.
   - All `*-out` files are written atomically **before** returning `ExitBlocker`.
4. **Fix Lost `FixHint`, Truncated Annotations & Missing Hotspot Wiring:**
   - Include `f.FixHint` in `review.Packet.FormatMarkdown()` (`internal/review/review_format.go`) for active blockers and top advisories.
   - In `emitGitHubAnnotations(findings, limit)` (`cmd/loup/cmd_ci.go`), count total active blockers; if `totalBlockers > limit`, emit a trailing `::warning title=Loup Annotations Truncated::Showing 10 of N blockers; see Step Summary or SARIF artifact for full list.`
   - Pass cached `HotspotScoreByFile` (zero extra git log cost) into `verify.Options` and `review.BuildOptions` inside `cmdCI`.

### 3.2 Multi-Sink Single-Pass `loup ci` & Canonical Agent Fix Packet

1. **New Additive Flags on `loup ci` (`cmd/loup/cmd_ci.go`):**
   - `--format`: `text | json | sarif | gitlab-codequality | github-review | agent` (update `validateFormat`).
   - `--sarif-out <path>`, `--review-out <path>`, `--fix-packet-out <path>`, `--receipt-out <path>` (register all 4 in `reorderFlags`!).
2. **Canonical `model.AgentFixPacket` (`internal/model/model.go`):**
   Compact JSON (<=1500 tokens typical) enabling 1-shot deterministic agent repair:
   ```go
   type AgentFixPacket struct {
       SchemaVersion int            `json:"schema_version"` // 1
       BaseRef       string         `json:"base_ref"`
       HeadRef       string         `json:"head_ref"`
       Stage         string         `json:"stage"`
       Verdict       string         `json:"verdict"` // pass | block
       BlockerCount  int            `json:"blocker_count"`
       AdvisoryCount int            `json:"advisory_count"`
       RiskScore     int            `json:"risk_score"`
       RiskTier      string         `json:"risk_tier"`
       Items         []AgentFixItem `json:"items"` // Active blockers first, capped at 50
       Truncated     int            `json:"truncated,omitzero"`
       ReproCmd      string         `json:"repro_cmd"`
   }

   type AgentFixItem struct {
       RuleID     string    `json:"rule_id"`
       Category   string    `json:"category"`
       Severity   Severity  `json:"severity"`
       File       string    `json:"file"`
       Line       int       `json:"line"`
       EndLine    int       `json:"end_line,omitzero"`
       Message    string    `json:"message"`
       FixHint    string    `json:"fix_hint,omitzero"`
       HasAutoFix bool      `json:"has_autofix,omitzero"`
       Fix        *TextEdit `json:"fix,omitzero"`
       NoWaiver   bool      `json:"no_waiver,omitzero"`
   }
   ```
   - Update `model.Finding.Category` doc comment (`internal/model/model.go:188`) to include `pr-hygiene`, `ui-integrity`, `design-drift`, `slop-guard`.

### 3.3 Structural PR Integrity Gates (Bloat, Mixed Concerns, Waiver Budget)

Promote PR-size, domain-cohesion, and waiver-abuse checks into deterministic `category = "pr-hygiene"` findings (`internal/verify/pr_hygiene.go`), evaluated **after** `DetectStage` and `AssessDiffRisk` (so stage-aware severity is exact):

1. **Config Fields in `VerifyConfig` (`internal/config/config.go`):**
   ```go
   MaxBehavioralLOC int  `toml:"max_behavioral_loc,omitempty"` // 0 => default 600 (Advisory); >0 => explicit threshold (Blocker on StagePR+); <0 => disabled
   MaxDomainsPerPR  int  `toml:"max_domains_per_pr,omitempty"` // 0 => default 4 (Advisory); >0 => custom threshold; <0 => disabled
   MaxWaiversPerPR  *int `toml:"max_waivers_per_pr,omitempty"` // nil => default 5; 0 => disabled; <0 => validation error
   ```
   - Using `*int` for `MaxWaiversPerPR` guarantees `normalizeDefaults` NEVER clobbers an explicit `max_waivers_per_pr = 0`.
   - `loupTOMLPolicyFieldsChanged()` tracks all 3 fields; `loupTOMLWeakensDefaults()` flags `max_waivers_per_pr = 0` or negative disabling in code PRs.
2. **Three Deterministic Findings (`internal/verify/pr_hygiene.go`):**
   - `PR_BLOAT_EXCEEDED`: fires when `risk.BehavioralLOC` exceeds threshold (default advisory at 600 LOC; blocker ONLY when user explicitly sets `max_behavioral_loc > 0` AND stage is `StagePR`, `StageMergeQueue`, or `StageRelease` — ALWAYS `Advisory` on `StageLocal`/`StageDraftPR`). `FixHint` names top 3 largest files/domains to split.
   - `PR_MIXED_CONCERNS`: restricts the induced subgraph strictly to **changed production code files** (`prodCodeFiles` present as `NodeFile` vertices in `evalGraph` — excluding `.md`, `.yml`, `.json`, `.css`, `.sql`, and test files!). Computes **undirected** connected components in `evalGraph` (skipped cleanly when `evalGraph == nil`). Fires `AdvisoryOnly: true` when connected components `>= 3` AND distinct domains `>= threshold`.
   - `PR_WAIVER_BUDGET_EXCEEDED`: counts newly introduced inline waiver directives across all supported comment syntaxes (`//`, `#`, `--` `loup:allow`) on **string-literal-masked** added lines, exempting `.md`/docs files and `*_test.*`/`testdata/`/`fixtures/` test files (so documenting or unit-testing `loup:allow` never self-blocks!). When count exceeds `MaxWaiversPerPR` (default 5): emits `Severity: SevBlocker, NoInlineWaiver: true` on `StagePR`/`StageMergeQueue`/`StageRelease`, and `Severity: SevAdvisory, NoInlineWaiver: false` on `StageLocal`/`StageDraftPR`.

### 3.4 Lifecycle Stages, Multi-Forge Detection, Parallel Adapters & Matrix Tests

1. **Add `StageDraftPR` (`internal/verify/stage.go`, `internal/verify/engine_pipeline.go`):**
   - New constant `StageDraftPR ExecutionStage = "draft_pr"`.
   - Detection precedence in `DetectStage` (strict order — release and merge_queue can NEVER be downgraded by draft env vars!):
     1. Explicit `opts.Stage` (`local | draft_pr | pr | merge_queue | release`).
     2. `StageRelease` (GitHub `refs/tags/*`, GitLab `CI_COMMIT_TAG`, Bitbucket `BITBUCKET_TAG`, Azure `BUILD_SOURCEBRANCH` `refs/tags/*`).
     3. `StageMergeQueue` (GitHub `merge_group` or default-branch push; GitLab `CI_MERGE_REQUEST_EVENT_TYPE == "merge_train"` or default-branch push; Bitbucket/Azure default-branch push).
     4. `StageDraftPR` (GitHub `$GITHUB_EVENT_PATH` JSON capped at 256 KiB with `pull_request.draft == true`, or `LOUP_PR_DRAFT=1`, or GitLab `CI_MERGE_REQUEST_TITLE` prefixed `Draft:` / `WIP:`).
     5. `StagePR` (default).
   - **Enforcement invariants (closing all `strict`-leak bugs):**
     - Both `applyStageAndRiskPolicy` (`stage.go`) AND `finalizeFindingsWithRaw` (`engine_pipeline.go:247`) MUST gate `promoteStrict` with `stage != StageLocal && stage != StageDraftPR`!
     - `downgradeWorkflow` applies to BOTH `StageLocal` and `StageDraftPR`.
     - `detectUnusedInlineAllows` (`stage.go:249`) sets `AdvisoryOnly: stage == StageLocal || stage == StageDraftPR || stage == StagePR`.
     - Add `PR_BLOAT_EXCEEDED` (and Spec 12 workflow/UI blockers listed in Spec 12 §1) to `isWorkflowHygieneBlocker`.
2. **Concurrent Trusted Adapters (`cmd/loup/cmd_ingest.go`):**
   - Execute independent `[[adapters]]` concurrently with bounded worker pool (`min(4, runtime.NumCPU())`), storing outputs in an indexed `results[i]` slice for deterministic merge ordering.
   - Scope `defer os.RemoveAll(tmpDir)` inside each per-adapter helper function (fixing the loop-scoped `defer` in `cmd_ingest.go:263`).
3. **Fix Generated Workflow, Action Outputs & Dogfood Loup's Own CI (`internal/setup/init.go`, `action/action.yml`, `.github/workflows/ci.yml`):**
   - **Keep canonical filename `.github/workflows/loup-check.yml`** (matching `init.go:81`, `tamper.go:418` `isPolicyFile`, and `setup.Uninstall`!).
   - Generated `.github/workflows/loup-check.yml`:
     - Triggers: `pull_request:`, `merge_group:`, `push: { branches: [main] }` (eliminating duplicate PR runs).
     - Concurrency: `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` (never cancels `main` or `merge_group`).
     - Caches **`.git/loup`** (Loup's real `repo.CacheDir()`!) via `actions/cache@v4`.
     - Passes `--sarif-out`, `--fix-packet-out`, `--receipt-out` in one `loup ci` invocation.
   - Update `action/action.yml` to expose inputs (`sarif-out`, `review-out`, `fix-packet-out`, `receipt-out`, `adapters`, `stage`) and step outputs (`fix_packet_path`, `sarif_path`, `receipt_path`).
   - Update Loup's own `.github/workflows/ci.yml`: add `merge_group:`, fix `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, and dogfood `./loup ci` on PRs and `merge_group`.
4. **Sharded Matrix Output for `loup changed --tests` (`internal/graph/tests_pair.go`, `cmd/loup/cmd_docs.go`):**
   - Add `--format github-matrix` (and `--shards N`, default 4) emitting valid GitHub Actions matrix JSON:
     - When tests exist: `{"has_tests":true,"include":[{"shard":1,"packages":"..."}]}`.
     - On docs-only / zero-test PRs: `{"has_tests":false,"include":[]}` so workflows can guard `if: fromJSON(needs.plan.outputs.matrix).has_tests` without failing `strategy.matrix`.

### 3.5 Deterministic Verification Receipt (`--receipt-out`)

Emit a canonical JSON receipt (`internal/model/model.go`, `internal/verify/receipt.go`):

```go
type VerificationReceipt struct {
    SchemaVersion    int      `json:"schema_version"` // 1
    LoupVersion      string   `json:"loup_version"`
    TimestampUTC     string   `json:"timestamp_utc"`      // RFC3339 audit metadata (non-hash field)
    BaseSHA          string   `json:"base_sha"`
    HeadSHA          string   `json:"head_sha"`
    PolicyTreeSHA256 string   `json:"policy_tree_sha256"` // Deterministic SHA-256 of BaseRef policy tree
    Stage            string   `json:"stage"`
    Profile          string   `json:"profile"`
    RiskScore        int      `json:"risk_score"`
    RiskTier         string   `json:"risk_tier"`
    FilesChecked     int      `json:"files_checked"`
    BlockerCount     int      `json:"blocker_count"`
    AdvisoryCount    int      `json:"advisory_count"`
    WaiverCount      int      `json:"waiver_count"`
    BaselineMatched  int      `json:"baseline_matched"`
    Verdict          string   `json:"verdict"` // pass | block
    AdaptersRun      []string `json:"adapters_run,omitzero"`
    PacksActive      []string `json:"packs_active,omitzero"` // Seam S6: populated by Spec 12 packs
}
```

- `PolicyTreeSHA256` hashes every existing BaseRef policy file in canonical sorted path order (`path + "\x00" + sha256(bytes) + "\n"`):
  - `loup.toml`
  - `.loup/rules/*.toml`
  - `.loup/sg-rules/*.{yml,yaml}`
  - `.loup/languages/*.{toml,scm}`
  - `.loup/baseline.json` (or configured `baseline_path`)
  - `DESIGN.md` / `docs/DESIGN.md` / `verify.design_system_path` (when present at BaseRef)
- `PolicyTreeSHA256`, `Verdict`, counts, and `RiskScore` are strictly deterministic across reruns; `TimestampUTC` is RFC3339 audit metadata.

---

## 4. Implementation Waves & Verification Plan (Spec 11)

| Wave | Deliverables | Files Touched |
|---|---|---|
| **Wave 11A: Zero-Regression & Seams S1–S3** | `config.go` seams (`*int MaxWaiversPerPR`, reserved `Packs`/`DesignSystemPath`/`JITDesignCapsule`, `validateRepoRelDir`, `ApplyLocalOverrides`), `tamper.go` updated `loupTOMLPolicyFieldsChanged` + `loupTOMLWeakensDefaults`, `model.go` telemetry + `AgentFixPacket` + `VerificationReceipt`, `init.go` / `cmd_ops.go` no auto-docs & no auto-`AGENTS.md` (keep `--no-docs` alias), `skill.go` conditional triggers, `autowrap_jit.go` explicit-only JIT + dedicated capsule slot, `cmd_hook.go` + `main.go` cooperative `Stop` timeout & `TokensInjectedEst` telemetry, delete all 4 tracked `docs/loup/*.md` & set Loup `loup.toml` to `ephemeral`. | `internal/model/`, `internal/config/`, `internal/verify/tamper.go`, `internal/setup/`, `internal/hooks/`, `cmd/loup/cmd_hook.go`, `cmd/loup/cmd_ops.go`, `cmd/loup/main.go`, `loup.toml`, `docs/loup/` |
| **Wave 11B: ROI, Explain & Zero-Write Day-0 Audit** | Net-Token Balance Sheet in `internal/analytics/` & `loup stats --gain`, `--explain` in `loup check` & `loup ctx`, read-only zero-write `loup docs audit` scorecard, 2-tier `loup --help`, `README.md` overhaul. | `internal/analytics/`, `internal/docs/`, `cmd/loup/cmd_ops.go`, `cmd/loup/cmd_verify.go`, `cmd/loup/cmd_docs.go`, `cmd/loup/main.go`, `README.md` |
| **Wave 11C: CI Control Plane Upgrade (Seams S4–S6)** | `evalGraph` overlay fix, empty-diff fast-path, unified `emitCISinks` + bounded `$GITHUB_STEP_SUMMARY` (<900 KiB) on all exits including tampering & synthesized `RULE_FIXTURE_FAILED`, `FixHint` in Markdown, >10 annotation warning, `HotspotScoreByFile`, multi-sink `loup ci` + `--format agent` + `--receipt-out` (`PolicyTreeSHA256`), `PR_BLOAT_EXCEEDED`/`PR_MIXED_CONCERNS`/`PR_WAIVER_BUDGET_EXCEEDED`, `StageDraftPR` (closing `strict` leak), multi-forge detection, concurrent `[[adapters]]`, `--format github-matrix` (`has_tests`), `.github/workflows/loup-check.yml` template fix (cache `.git/loup`), `action/action.yml` inputs/outputs, dogfood `.github/workflows/ci.yml`. | `internal/verify/`, `internal/review/`, `internal/graph/tests_pair.go`, `cmd/loup/cmd_ci.go`, `cmd/loup/cmd_ingest.go`, `internal/setup/init.go`, `action/action.yml`, `.github/workflows/ci.yml` |
| **Wave 11D: Benchmarks & Binary Packaging** | OSS benchmark harness (`eval/bench_oss_test.go`, `scripts/`), `BENCHMARKS.md`, `.goreleaser.yml` (`loup_v{{ .Version }}_{{ .Os }}_{{ .Arch }}`), `scripts/install.sh` & `scripts/install.ps1`. | `eval/`, `scripts/`, `.goreleaser.yml`, `BENCHMARKS.md` |

### Acceptance Criteria (Spec 11)
1. `go vet ./...` and `go test -tags gotreesitter_no_copyleft -count=1 -p 4 ./...` pass 100%, `CGO_ENABLED=0 go build -tags gotreesitter_no_copyleft ./cmd/loup` succeeds.
2. Fresh `loup init` writes **0** generated markdown docs and **0** new `AGENTS.md` files (unless `--with-docs`/`--write-agents` passed).
3. `loup docs audit` runs cleanly outside a git repo and writes **0** bytes to `.git/loup/`.
4. `PreToolUse` on a file with no matching explicit rules/invariants/memory/KB emits **0 bytes** (`0` tokens) in `<20ms`; non-blocking JIT injections log `Passed: true, HookBlocked: 0, TokensInjectedEst > 0`.
5. `Stop` hook cooperatively cancels `indexRepo` on `stop_timeout_ms`, writes no partial cache, and executes the diff-only fallback using a fresh short context.
6. `loup ci` on tampering, fixture failure, and empty-diff paths always writes requested `--sarif-out`, `--fix-packet-out`, `--receipt-out`, and bounded `<900 KiB` `$GITHUB_STEP_SUMMARY` before exiting.
7. `StageDraftPR` with `verify.mode = "strict"` never promotes non-core advisories to Blocker and downgrades workflow blockers while keeping Core Integrity enforced.
8. `CheckRuleTamperingWithTOML` catches changes to `verify.packs`, `verify.max_waivers_per_pr`, `verify.design_system_path`, and `hooks.stop_timeout_ms` inside code PRs.
9. `loup check` on `A..B` with dirty working tree produces identical `RiskScore` and findings to a clean checkout.
10. All 7 DAG rules in `.loup/rules/loup-dag.toml` pass (`loup check` dogfooding) and every Seam (S1–S6) has dedicated unit tests passing before Spec 12 begins.

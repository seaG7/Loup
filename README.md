<div align="center">

# Loup

**Deterministic Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Core-3 + SCIP](https://img.shields.io/badge/Core--3%20Native-Go%20%7C%20TS%2FJS%20%7C%20Python%20%2B%20SCIP-6366f1)](#language-support-tiers)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#why-loup-is-built-differently)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Single pure-Go static binary (`CGO_ENABLED=0`). **0 MB idle RAM. 0 background daemons. $0 LLM tokens. 100% offline CI.**  
Works with **any AI coding agent** (4 Tier-1 native hook harnesses: Claude Code, Codex CLI, Cursor, Google Antigravity + open `.agents/skills/loup/SKILL.md` for OpenCode, Gemini CLI, Windsurf, Grok, Cline, Aider, and more) — or plain `git`.

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a>
</p>

</div>

---

## Why Loup Is Built Differently

Most AI dev tools fail in production for predictable, well-documented reasons: auto-generated repo docs bloat context windows and lower solve rates, noisy review bots get muted after crying wolf, hooks on every file read add latency without value, and static linters miss cross-file architectural regressions and test tampering.

Loup is engineered strictly around what measurably helps — and deliberately avoids what hurts:

| Common Failure Mode | How Loup Solves It |
| :--- | :--- |
| **Bloated `AGENTS.md` / auto-generated docs** degrade model reasoning and burn startup tokens. | **Zero auto-generated AI prose.** `loup init` writes `0` derived docs and `0` startup prompt files by default (`startup_token_budget = 150`, compact `<= 120 tok` skill). Architecture maps stay strictly on-demand; scoped project knowledge loads just-in-time only for edited files. |
| **Tools competing with native `Read`/`grep`** force extra round-trips and slow agents down. | **Single-Responsibility skill (`<= 120 tok`).** Agents keep native file read/grep for routine lookups and call Loup only for deterministic graph facts models cannot compute reliably: caller blast radius (`--impact`), branch diff context (`--diff`), noisy log compression, and scoped memory. |
| **Hooks firing on every read** add 20–50 process spawns per session. | **Zero read-hook overhead.** Default `minimal` hooks cover mutating shell/edit actions and diff-only `Stop` checks (`0 ms` on `Read`/`read_file`, in-process `PreToolUse p95 <= 25 ms`, diff-only `Stop p95 <= 150 ms` on `< 10k` files, `< 2 ms` repeat clean `Stop`, fail-open timeout). |
| **One-size-fits-all tooling** breaks Unity/Unreal/monorepo workflows with irrelevant rules. | **Silent archetype adaptation.** Loup detects monorepos, web frontends, backend services, CLI/bots, and game engines (Unity, Godot, Unreal) — excluding engine caches/assets (`Library/`, `Temp/`, `.meta`, `.prefab`) and adapting test runners without manual config or framework hacks. |
| **Soft checks get bypassed; noisy bots get muted.** | **Tamper-proof BaseRef gates + calm review triage.** Policies load strictly from `BaseRef`/`HEAD`, `HardBlocker`s reject inline waivers, PR inline comments emit **strictly `SevBlocker`** (`<= 10`, `0` advisory spam), and `loup review` assigns strictly informational `Triage` (`routine`, `quick-scan`, `recommended`) that never blocks CI. |
| **Unmeasured harnesses silently regress velocity.** | **Honest 3-pillar local ROI.** `loup stats --gain` tracks Compression Efficiency (minus `wrap recall`), JIT Context Cost, Guardrail Value, hook latency/timeouts, `AUTO_DEMOTE` on noisy advisories, and a blunt `ROI Verdict` (`NET POSITIVE`, `DEGRADED`, `INFLATION WARNING`, `LATENCY WARNING`, `OVERHEAD WARNING`). |

---

## Try It in 30 Seconds (Zero Setup, Zero Writes)

```bash
# Audit environment, binary size, Windows OS spawn, and AGENTS.md/SKILL.md budget (0 bytes written)
loup doctor
loup doctor --context

# Run deterministic commit integrity checks against your current diff
loup check --explain

# Compress noisy test/build output into a 1-line PASS or clustered Repair Brief (never inflates short logs)
loup wrap -- go test ./...

# Inspect your honest 3-pillar Net-Token Balance Sheet, hook latency, and ROI verdict
loup stats --gain
```

---

## Quickstart

### 1. Install (Prebuilt Static Binary — No Go Toolchain Required)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.ps1 | iex
```

Or build the slim Core-3 binary (`<= 25 MB`) from source (Go 1.26+):

```bash
# macOS / Linux
bash scripts/build-local.sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/install-local.ps1
```

### 2. Initialize Once in Any Repository (< 5s, Zero Tracked Files by Default)

```bash
# Zero-footprint local setup (default: 0 tracked files via .git/info/exclude, minimal hooks, <= 120 tok skill)
loup init

# Optional local git pre-commit gate (`loup check --mode fast --staged`)
loup hook git-install

# Or committed team setup (loup.toml + CI workflow + conditional skill)
loup init --team --skill

# Upgrade an existing Loup repo after updating the binary (removes deprecated hooks/MCP/config keys/caches, refreshes hooks/skills/CI)
loup init --upgrade --dry-run
loup init --upgrade

# Sterile removal (preserves foreign hooks, foreign MCP servers, and local telemetry unless --purge)
loup init --uninstall
```

### 3. Daily Workflow (12 Canonical Commands)

```bash
# 1. Inspect caller blast radius before refactoring an exported API, resume a branch, or run structural AST search
loup ctx --impact internal/auth/token.go#VerifyToken
loup ctx --diff
loup ctx search --ast "VerifyToken(\$TOK)"

# 2. Run only graph-targeted tests for your diff (1-line PASS or clustered Repair Brief)
loup test

# 3. Wrap any noisy build or test command (zero-inflation on short logs)
loup wrap -- go test ./...

# 4. Run deterministic commit integrity checks locally or in single-pass CI
loup check --explain
loup check --fix
loup ci --sarif-out loup.sarif --fix-packet-out fix-packet.json --receipt-out receipt.json

# 5. Open the offline interactive Architecture & Metrics Studio (human-only HTML/SVG, zero git log by default)
loup map --open
loup map --refresh-metrics --open

# 6. Review a commit/PR in 30 seconds or verify honest local ROI
loup review
loup stats --gain
```

---

## Core Capabilities

| Capability | Why It Exists | Key Commands & Guarantees |
| :--- | :--- | :--- |
| **Deterministic Commit & CI Control Plane** | Catches defects standard linters miss: test deletion/weakening (`TEST_DELETED`, `ASSERTION_WEAKENED`, `SUT_MOCKED`), policy/config & lockfile tampering, broken callers, destructive SQL, secret leaks, and generated file edits. | `loup check` (`--fix`, `--worktrees`, `--ingest`, `--adapters`, `baseline`, `rule`), `loup ci`. Policies load strictly from `BaseRef`; `HardBlocker`s reject inline waivers; 1-step recipes & 3-strike `[ESCALATE TO USER]` circuit breaker; emits SARIF + `AgentFixPacket` v2 + Receipt in one pass; ingests SARIF, Gitleaks, TruffleHog, Trivy, Biome, Squawk, OASDiff, ast-grep. |
| **On-Demand Graph Context & Structural Search** | Replaces blind multi-file scans with bounded, pull-based graph facts: exact caller impact (with recent commit intent + targeted test command), enclosing symbol lookup (`file:line`), batch AST symbol reads (`file#Symbol`), multi-hop callers (`--refs --depth N`), interface implementors (`--impls`), stacktrace context (`--from-error`), and structural `--ast` + KB/memory BM25 search. | `loup ctx` (`--impact`, `--diff`, `--refs`, `--trace`, `--impls`, `--from-error`, `search --ast`). **$0 LLM**, strictly CLI-first with `0` MCP schema tax. |
| **Unified Scoped Knowledge Base** | Keeps architectural rules, subtle invariants, session handoffs, and domain terms synced to live AST symbols instead of rotting in a wiki or bloating root prompt files. | `.loup/rules/*.toml`, `// loup:invariant:`, `loup kb` (`add`, `new`, `list`, `check`, `handoff`, `prune`, `forget`, `reverify`), `loup doctor --context`. Automatic `[STALE]` AST anchor verification across both `docs/kb/*.md` and `.loup/memory.jsonl`. |
| **Diff-Scoped Test Runner & Zero-Inflation Log Compressor** | Eliminates running unrelated test suites and stops thousand-line logs from drowning context windows while never inflating short outputs (`<= 30` lines). | `loup test` (`changed`, `--keep-going`, `verify.test_cmd`, monorepo package scoping with BaseRef wrapper trust), `loup wrap` (`recall`, `discover`, `--sarif`, `--junit`, `--stdin`, `--from-gh`). 1-line PASS, clustered Repair Brief + Strike-3 Pivot Brief, exact exit code preserved. |
| **Minimal-Overhead Tier-1 Agent Hooks** | Enforces guardrails and delivers scoped invariants at mutation time across **4 Tier-1 native harnesses** (Claude Code, Codex CLI, Cursor, Google Antigravity) plus open `.agents/skills/loup/SKILL.md` for all other agents and `git pre-commit`. | `loup hook` (`install`, `uninstall`, `git-install`, `pre`, `post`, `stop`, `subagent-stop`). `0 ms` on `Read`/`read_file`, in-process `PreToolUse p95 <= 25 ms`, diff-only `Stop p95 <= 150 ms`, opt-in `PostToolUse` O(1) nudge (`>= 3` deps). |
| **Human-First Visual Maps & 30-Second PR Review** | Gives engineers an offline interactive architecture graph (with noise filters and objective 4-axis `Hotspots & Debt`) and a 30-second PR summary (`<= 2500 tok`) with `BEFORE -> AFTER` signatures, high-signal behavioral deltas, and `0` advisory PR comment spam. | `loup map` (`--open`, `--refresh-metrics`, `--format mermaid\|ascii`, `--diff`, `--scope`, `--reaches`, `--deps-of`, `--path`, `--flow`), `loup review` (identical `HumanReviewTier` parity with `loup ci`). |
| **Honest 3-Pillar ROI Analytics & Auto-Demotion** | Surfaces real hotspots (`Churn90d x CC`), 14-day code rework, hidden non-import co-change pairs, RLE-normalized AST clones, slow hook phases, and auto-demotes noisy advisories. | `loup stats --gain` (3-pillar balance sheet, `hook-trace.tsv`, `AUTO_DEMOTE`, scrubbed `--export` and `merge`). 100% local in `<git-common-dir>/loup/`. |

---

## Language Support Tiers

Loup ships a single pure-Go slim binary (`CGO_ENABLED=0`, `<= 25 MB`, 5 Core-3 grammars in [`scripts/build-tags.txt`](scripts/build-tags.txt)) built around an honest **2-layer model**:

1. **Universal Control Plane (Any Git Repository, Zero Framework Hacks):**
   - `loup wrap` (zero-inflation test/build log compression), `loup hook` (minimal Tier-1 hooks), `loup kb` (scoped memory & knowledge base), `loup doctor --context`, `loup stats --gain`, `loup review`, `loup check --worktrees`, secret scanning, policy/toolchain/lockfile anti-tampering, `@generated` guard, pure-Go SQL migration safety, external linter/SAST orchestration (`[[adapters]]` / `--ingest`), and silent engine/cache exclusions (`WorkspaceTopology` for Unity/Godot/Unreal/monorepos).
   - **Compiler-exact graph for any other language (`C#`, `Rust`, `Java`, `Kotlin`, `C++`, etc.):** drop in an `index.scip` / `.loup/scip/*.scip` file (from `scip-dotnet`, `rust-analyzer`, `scip-java`, `scip-clang`, etc.) or add a declarative `.loup/languages/<lang>.toml` overlay (loaded from `BaseRef`, zero recompilation).
2. **Core-3 Native Deep AST, Call Graph & Test Anti-Cheat (Built-in, Zero External Indexer Needed):**
   - **Go**, **TypeScript / TSX / JavaScript** (including monorepo workspaces, tsconfig references, barrels, CJS, NestJS DI, and zero-grammar `.vue`/`.svelte` `<script>` extraction), and **Python** (including `pyproject.toml`/`uv`/`poetry` roots, `self.<attr>`, `__all__`, PEP 420, `TYPE_CHECKING`, and FastAPI `Depends`), plus pure-Go `CREATE/ALTER TABLE` extraction for `.sql` migrations.
   - Native language-specific style/bug linting is intentionally delegated to best-in-class native tools (`golangci-lint`, `ruff`, `mypy`, `eslint`, `biome`) via `[[adapters]]` / `--ingest`.

---

## Architecture

Loup enforces its own strict **8-layer acyclic package DAG** via [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml) across all packages.

```mermaid
flowchart TD
    L7["cmd/loup (CLI & Hook Runner)"]
    L6A["internal/hooks (Tier-1 Agent Bridge)"]
    L6B["internal/setup (Init / Doctor / Skill)"]
    L6C["internal/analytics (Survival / Entropy / Runs / Hotspots)"]

    L5A["internal/verify (Integrity Gate & Autofix)"]
    L5B["internal/docs (Context Audit & loup ctx)"]
    L5C["internal/digest (Clustered Brief & Adapters)"]
    L5D["internal/review (30s Commit Review & SARIF/GitHub)"]
    L5E["internal/view (Stratified ASCII / Mermaid / Diff / Queries)"]
    L5F["internal/mapgen (Offline Interactive Map Studio)"]
    L5G["internal/worktree (Read-Only Semantic Conflict Check)"]
    L5H["internal/index (Incremental Repo Indexing & Caching)"]

    L4["internal/rules (TOML & ast-grep) + internal/docindex (KB, Memory & BM25)"]
    L3A["internal/graph (Export-Only CSR, PageRank, Flows, SCIP, CBOR+Zstd Cache)"]
    L3B["internal/layout (Pure-Go Sugiyama Layout — 0 internal deps)"]
    L2["internal/astcore (Core-3 Pure-Go AST + .loup/languages)"]
    L1["internal/gitrepo + internal/config"]
    L0["internal/model (Shared Types & Exit Codes)"]

    L7 --> L6A & L6B & L6C & L5A & L5B & L5C & L5D & L5E & L5F & L5G & L5H
    L6A --> L5A
    L5A & L5B & L5D & L5E & L5F & L5G & L5H --> L3A
    L5E & L5F --> L3B
    L5A & L5B & L5F & L5G --> L4
    L4 --> L3A --> L2 --> L1 --> L0
```

---

## CLI Reference (12 Canonical Commands)

| Command | Purpose |
| :--- | :--- |
| `loup init [--local\|--team] [--upgrade [--global] [--reset-stats]] [--auto-wrap] [--full-hooks] [--write-agents] [--skill] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--team\|--purge]]` | Zero-footprint local (default, `< 5s`, `0` tracked files) or `--team` setup with silent archetype detection; `--upgrade` removes deprecated hooks/MCP/config keys/caches and refreshes hooks/skills/CI; bare `--uninstall` removes only local caches/hooks without touching git-tracked team files. |
| `loup doctor [--context [--strict] [--migrate [--apply]]] [--format text\|json]` | Strictly read-only (`0` bytes written) harness, binary size, live `hook-trace.tsv` latency, SCIP, Windows OS spawn/Defender, and root AI context audit. |
| `loup check [range \| baseline <capture\|tighten> \| rule <test\|backtest\|pack>] [--staged\|--uncommitted] [--fix] [--fix-tests] [--worktrees] [--ingest <fmt>:<path>] [--adapters] [--review] [--explain] [--format text\|agent\|json\|sarif\|github-review]` | Deterministic verification control plane, BaseRef policy anti-tampering, built-in safe `--fix` autofixes, ratchet baselines, and custom rule testing/backtesting. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--ingest <fmt>:<path>] [--adapters] [--annotations] [--summary-out path] [--sarif-out path] [--review-out path] [--fix-packet-out path] [--receipt-out path]` | Single-pass CI gate emitting `::error::` annotations, 30-second Step Summary (`2500 tok`), SARIF, `AgentFixPacket` v2, and cryptographic Verification Receipt. |
| `loup ctx [search [--ast "<pat>"] "<query>" \| --diff \| --skeleton <dir\|files> \| --impact\|--refs\|--trace\|--impls\|--from-error [last\|<id>]] [--prompt] [--depth N] [--budget N] [target \| file#Symbol \| file#L10-L40 \| file:line ...]` | Pull-based bounded graph context, instant `<40ms` AST skeletons (`--skeleton`), prompt-wrapped `<loup_context>` output (`--prompt`), 1-shot caller impact (`--impact`), unified surgical batch reads (`file#Symbol` / `file#L10-L40`), call-chain traces (`--trace`), interface implementors (`--impls`), stacktrace lookup (`--from-error last`), and structural `--ast` + KB/memory BM25 search. |
| `loup test [changed [--tests] [--format github-outputs\|github-matrix] \| --failed \| --fail-fast \| --base <ref>] [--dry-run] [--allow-wrappers] [--budget N]` | Graph-targeted paired test execution across monorepos (0-index fast path on test-only diffs, `--failed` to re-run only failed tests, BaseRef wrapper verification, 1-line PASS / clustered Repair Brief) and CI test-matrix selection. |
| `loup wrap [discover \| recall [<id>\|--last] [-C N] \| --sarif\|--junit\|--go-test-json\|--from-gh\|--stdin\|-] [--budget N] -- <cmd> [args...]` | Zero-inflation log compression for test/build/Docker/CLI commands and external reports (incl. Trivy/Pyright/Biome/Ruff/Jest/Vitest), with local zstd recall and Strike-3 Pivot Brief. |
| `loup map [--format mermaid\|ascii] [--diff <working\|range>] [--scope <domain>] [--reaches <t>] [--deps-of <s>] [--path <from> <to>] [--flow <q>] [--refresh-metrics] [--open]` | Offline `file://`-safe HTML/SVG Architecture & Metrics Studio (full-graph SCC cycle detection, zero `git log` by default, noise filters, 4-axis objective `Hotspots & Debt`) plus CLI Mermaid/ASCII views and dependency queries. |
| `loup review [commit\|range] [--base ref] [--ci] [--budget N] [--format text\|agent\|json\|markdown]` | 30-second commit review packet (`2500 tok` default, plus compact `--format agent`) with `BEFORE -> AFTER` surface deltas, high-signal behavioral deltas, Diff Mermaid, and identical `HumanReviewTier` parity with `loup ci`. |
| `loup stats [--gain \| --health \| --adapt [--apply] \| --reset-window \| --all-time] [--days N] [--format text\|json\|markdown] [--open] [--export <path>] \| merge <files...>` | Honest 3-pillar Net-Token Balance Sheet, operational health (`PhaseMs`, `AgentCounts`, hook budgets), `ROI Verdict`, `AUTO_DEMOTE` advisory hygiene, 14-day survival, and hidden co-changes. |
| `loup kb <add \| new \| list \| check \| handoff \| prune \| forget \| reverify [--stale [--rebind]]>` | Unified scoped knowledge base: merge-safe `.loup/memory.jsonl`, `docs/kb/*.md`, and inline `// loup:invariant:` code comments with AST anchor drift verification and `--rebind` for moved symbols. |
| `loup hook <install\|uninstall\|git-install\|pre\|post\|stop\|subagent-stop> [--agent claude\|codex\|cursor\|antigravity\|all] [--profile minimal\|standard\|full]` | Installs and executes Tier-1 native agent hooks and local git `pre-commit` gates. |

### Stable Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Pass / Clean |
| `1` | Blocker finding(s) detected (CI gate failure) |
| `2` | Hook block (`loup hook pre\|post\|stop` — feeds `stderr` directly back to the agent) / Waiver required |
| `3` | Runtime, configuration, or usage error |

---

## Limitations & Where Loup Is Not Needed

Loup is built to be honest about its boundaries:

- **Not a replacement for type-checkers or SAST compilers:** Loup's tree-sitter CSR graph resolves Tier-1 call/blast edges without running a full language server. For compiler-exact dynamic dispatch or deep interprocedural taint analysis, feed `index.scip` or external scanners (`gitleaks`, `golangci-lint`, `semgrep`, `ruff`, `biome`) via `--ingest` / `[[adapters]]`.
- **Windows Defender OS process-spawn overhead:** While `PreToolUse` in-process work runs in `<= 25 ms`, Windows Defender real-time scanning can add `100–200 ms` per executable spawn unless the `loup.exe` directory is excluded (`loup doctor` detects this automatically and prints the exact exclusion command).
- **Tiny single-file scripts or throwaway prototypes:** On a 1-file script with no tests or architecture boundaries, plain `git` and native agent tools are already fast enough — you do not need a graph harness.
- **No LLM-powered code review or prose generation:** Loup intentionally spends `$0` on LLM calls and never auto-generates repository documentation or subjective style critiques.

---

## GitHub Actions Integration

Use the zero-Node.js Composite Action directly in any workflow:

```yaml
name: Loup Commit Integrity
on: [push, pull_request]

permissions:
  contents: read

jobs:
  loup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: seaG7/Loup/action@main # pin to a release tag once published
        with:
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
```

---

## Security & Zero-Bypass Model

- **BaseRef Policy & Wrapper Trust:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, and `.loup/languages/*.toml` are loaded from `BaseRef` / `HEAD` so a commit cannot weaken or disable its own verification gate; `loup test` verifies local wrappers (`./gradlew`, `./mvnw`) against `BaseRef` before execution.
- **Unbypassable `HardBlocker`s:** Test deletion, assertion weakening, unconditional skips, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR`, and `LOCKFILE_HASH_TAMPERING` reject inline `// loup:allow`, `disabled_rules`, and `exclude_paths`.
- **Fail-Closed Offline Mode & Scrubbed Local Telemetry:** `LOUP_OFFLINE=1` or `offline = true` blocks all optional network calls (`--from-gh`, `phantom_package_check`). Opt-in network modes shell out to `gh` (preferred) or `curl` (stdin `-K -`, never tokens in argv) so the slim binary carries `0` `net/http` / `crypto/tls` dependencies. Local telemetry (`runs.jsonl`, `hook-trace.tsv`, and `loup stats --export`) automatically scrubs home paths, Bearer tokens, URI credentials, CLI secret flags, and API key prefixes.
- **Kernel-Confined File Reads & Staged Index Fidelity:** Source snippets, `--fix` edits, and `.loup/` writes use Go's `os.OpenRoot` (immune to symlink escape), and `loup check --staged` reads exact `:0:<path>` Git index blobs rather than the disk working tree.

See [SECURITY.md](SECURITY.md), [BENCHMARKS.md](BENCHMARKS.md), and [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

---

## License

Licensed under the [Apache License 2.0](LICENSE).

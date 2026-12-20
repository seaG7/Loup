<div align="center">

# Loup

**Deterministic Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Languages](https://img.shields.io/badge/AST%20Grammars-202%2B%20Languages-6366f1)](#universal-202-language-engine)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#why-loup-is-built-differently)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Single pure-Go static binary (`CGO_ENABLED=0`). **0 MB idle RAM. 0 background daemons. $0 LLM tokens. 100% offline CI.**  
Works with **any AI coding agent** — Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Google Antigravity, Windsurf, Grok Build, Kimi, DeepSeek, Aider — or plain `git`.

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a>
</p>

</div>

---

## Why Loup Is Built Differently

Most AI dev tools fail in production for predictable, well-documented reasons: auto-generated repo docs bloat context windows and **lower solve rates**, noisy review bots get muted after crying wolf, hooks on every file read add latency without value, and static linters miss cross-file architectural regressions and test tampering.

Loup is engineered strictly around what measurably helps — and deliberately avoids what hurts:

| Common Failure Mode | How Loup Solves It |
| :--- | :--- |
| **Bloated `AGENTS.md` / auto-generated docs** degrade model reasoning and burn startup tokens. | **Zero auto-generated AI prose.** `loup init` writes `0` derived docs and `0` startup prompt files by default. Architecture maps and human docs stay strictly on-demand; project knowledge loads just-in-time for the exact files being edited. |
| **Tools competing with native `Read`/`grep`** force extra round-trips and slow agents down. | **Single-Responsibility skill.** Agents keep native file read/grep for routine lookups and call Loup only for deterministic graph facts models cannot compute reliably: caller blast radius (`--impact`), branch diff context (`--diff`), noisy log compression, and scoped domain memory. |
| **Hooks firing on every read** add 20–50 process spawns per session. | **Zero read-hook overhead.** Default `PreToolUse` matchers cover mutating shell/edit actions only (`0 ms` on `Read`/`read_file`), stay silent unless an explicit rule/invariant matches, and memoize clean `Stop` checks by tree content (`<2 ms` on repeat turns) with a hard fail-open timeout. |
| **One-size-fits-all tooling** breaks Unity/Unreal/monorepo workflows with irrelevant rules. | **Silent archetype adaptation.** Loup automatically detects Unity, Godot, Unreal, monorepos, web frontends, backend services, and CLI/bots — excluding engine caches/serialized assets and adapting test and skill nudges without manual config. |
| **Soft checks get bypassed; noisy bots get muted.** | **Tamper-proof BaseRef gates + calm review triage.** Policies load strictly from `BaseRef`/`HEAD`, `HardBlocker`s cannot be waived inline, and `loup review` classifies commits into calibrated, strictly informational tiers (`routine`, `quick-scan`, `recommended`) that never stop CI. |
| **Unmeasured harnesses silently regress velocity.** | **Honest local ROI accounting.** `loup stats --gain` tracks `Tokens Saved - Tokens Injected`, cumulative hook wall-time, per-phase `p50`/`p95` latency, and a blunt 1-line `ROI Verdict` (`NET POSITIVE`, `OVERHEAD WARNING`, `LATENCY WARNING`) so you can verify Loup pays for itself. |

---

## Try It in 30 Seconds (Zero Setup, Zero Writes)

```bash
# Audit existing AGENTS.md / CLAUDE.md / .cursorrules for token bloat & stale refs (0 bytes written)
loup docs audit

# Run deterministic commit integrity checks against your current diff
loup check --explain

# Compress noisy test/build output into a 1-line PASS or clustered Repair Brief
loup wrap -- go test ./...

# Inspect your honest Net-Token Balance Sheet, hook wall-time, and ROI verdict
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

Or build from source (Go 1.26+):

```bash
go install -tags gotreesitter_no_copyleft github.com/seaG7/Loup/cmd/loup@latest
```

### 2. Initialize Once in Any Repository

```bash
# Zero-footprint local setup (default: 0 tracked files via .git/info/exclude, minimal hooks, auto-detected archetype)
loup init

# Optional local git pre-commit gate (`loup check --mode fast --staged`)
loup hook git-install

# Or committed team setup (loup.toml + CI workflow + conditional skill + optional 6-tool Micro-MCP)
loup init --team --skill --mcp
```

### 3. Eight-Command Daily Workflow

```bash
# 1. Inspect caller blast radius before refactoring an exported API, or resume a branch cleanly
loup ctx --impact internal/auth/token.go#VerifyToken
loup ctx --diff

# 2. Run only graph-targeted tests for your diff (1-line PASS or clustered Repair Brief)
loup test

# 3. Wrap any noisy build, test, or read-only git/gh/docker/kubectl command (60-90% compression)
loup wrap -- go test ./...

# 4. Run deterministic commit integrity checks locally or in single-pass CI
loup check --explain
loup ci --sarif-out loup.sarif --fix-packet-out fix-packet.json --receipt-out receipt.json

# 5. Open the offline interactive Architecture & Metrics Studio (human-only HTML/SVG)
loup map --open

# 6. Verify honest Net-Token ROI, hook wall-time, and rule health
loup stats --gain
```

Run `loup help --all` for full plumbing commands (`search`, `rule`, `remember`, `review`, `changed`, `docs`, `kb`, `baseline`, `doctor`, `tune`, `wt`).

---

## Core Capabilities

| Capability | Why It Exists | Key Commands & Guarantees |
| :--- | :--- | :--- |
| **Deterministic Commit & CI Control Plane** | Catches defects standard linters miss: test deletion/weakening (`TEST_DELETED`, `ASSERTION_WEAKENED`, `SUT_MOCKED`), policy/config & lockfile tampering, broken callers, destructive SQL, secret leaks, PR bloat, and UI/design-token drift. | `loup check` (`--staged`, `--fix`, `--mutate`, `--ingest`, `--adapters`), `loup ci`, `loup baseline`. Policies load strictly from `BaseRef`; `HardBlocker`s reject inline waivers; emits SARIF + Agent Fix Packet + Verification Receipt in one pass. |
| **On-Demand Graph Context & Structural Search** | Replaces full-file reads and prompt bloat with bounded, pull-based graph facts: exact caller impact, enclosing symbol lookup (`file:line`), batch AST symbol reads (`file#Symbol`), call-chain traces, and trigram/BM25F/`--ast` search. | `loup ctx` (`--impact`, `--diff`, `--task`, `--refs`, `--trace`), `loup search`, `loup mcp` (optional 6-tool stdio Micro-MCP). **$0 LLM**, CLI-first with `0` MCP schema tax by default. |
| **Scoped Knowledge & Domain Glossary** | Keeps institutional rules, subtle invariants, and ubiquitous-language terms synced to live AST symbols instead of rotting in a wiki or bloating root prompt files. | `.loup/rules/*.toml`, `// loup:invariant:`, `loup remember` (`--kind invariant\|pitfall\|term\|decision\|convention`, `--anchor <path#Sym>`), `loup kb`, `loup docs audit`. Automatic `[STALE]` anchor drift detection. |
| **Diff-Scoped Test Runner & Log Compressor** | Eliminates running unrelated test suites and stops thousand-line logs from drowning context windows. | `loup test` (CSR symbol blast radius across monorepo packages with BaseRef wrapper trust), `loup wrap`, `loup digest`. 60–90% compression, 1-line PASS, clustered Repair Brief + Strike-3 Pivot Brief, exact exit code preserved. |
| **Zero-Overhead Universal Agent Hooks** | Enforces guardrails and delivers scoped invariants at the exact moment of mutation across **8 native harnesses** (Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Antigravity, Windsurf, Grok Build) plus git pre-commit. | `loup hook` (`install`, `uninstall`, `git-install`, `pre`, `post`, `stop`, `pre-compact`, `session-start`). `0 ms` on `Read`/`read_file`, `<20 ms` `PreToolUse`, `<2 ms` repeat clean `Stop`, compaction continuity built into the minimal default profile. |
| **Human-First Visual Maps & Calibrated Review** | Gives engineers and leads an offline interactive architecture graph, blast-radius diff map, and self-contained commit review packet with `BEFORE -> AFTER` signatures, behavioral deltas, and `CODEOWNERS`. | `loup map --open`, `loup review` (calibrated informational `Triage: routine \| quick-scan \| recommended` that never blocks CI), `loup wt` (parallel worktree semantic conflict detection). Zero git churn (`output_mode = "ephemeral"`). |
| **Local ROI Analytics & Self-Tuning** | Surfaces fragile hotspots, 14-day code rework, hidden non-import co-change pairs, AST clones, slow hook phases, and proves whether Loup is net-positive in tokens and time. | `loup stats --gain`, `loup tune` (evidence-gated proposals with automatic 30-commit historical backtest rejecting >20% hit rates). 100% local in `<git-common-dir>/loup/`, PII/secret-scrubbed on write and `--export`. |

---

## One Canonical Knowledge Model

Every kind of project knowledge has exactly one home — keeping `AGENTS.md` / `CLAUDE.md` clean (`Grade A`, ~0 startup tokens) while delivering facts precisely when relevant:

| What to record | Where it lives | How developers & agents see it |
| :--- | :--- | :--- |
| Hard architectural or code boundary | `.loup/rules/*.toml` | Enforced deterministically in `loup check` / `loup ci` + JIT on scoped edits (tested via `loup rule test` & `backtest`) |
| File-local subtle invariant | `// loup:invariant: <text>` | Injected silently via `PreToolUse` only when editing that file |
| Scoped decision, pitfall, or domain term | `.loup/memory.jsonl` (`loup remember --kind ...`) | Merge-safe JSONL; self-verifies AST `--anchor` hashes in CI; delivered via scoped JIT & `loup ctx` |
| Deep architectural rationale (optional) | `docs/kb/*.md` / `docs/adr/*.md` | Validated by `loup kb check`; retrieved on demand via `loup ctx`, `loup review`, or explicit `applies_to` JIT |

---

## Universal 202+ Language Engine

Loup ships **one unified pure-Go engine** — no language lock-in, no CGo, no runtime downloads:

1. **Deep Native Analyzers:** Go (`go/parser` + `go/ast`), TypeScript / TSX / JavaScript, Python, Rust, and SQL DDL.
2. **202 Permissive Tree-Sitter Grammars (`-tags gotreesitter_no_copyleft`):** Built-in AST symbol, import, route, test, and anti-cheat extraction across Java, C#, Kotlin, C/C++, PHP, Ruby, Swift, Dart/Flutter, Elixir, Scala, Zig, HCL, Protobuf, GraphQL, Dockerfile, Bash, and 180+ more languages in a single static binary.
3. **Zero-Recompile Custom Languages (`.loup/languages/<lang>.toml` & `.scm`):** Drop a lightweight TOML pattern spec (for proprietary/enterprise DSLs such as 1C/BSL, ABAP, COBOL, or internal DSLs) or a Tree-sitter `.scm` query overlay into your repository — loaded safely from `BaseRef` with zero recompilation.

---

## Architecture

Loup enforces its own strict **8-layer acyclic package DAG** via [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml) and keeps every source file under 800 LOC (`loup doctor`).

```mermaid
flowchart TD
    L7["cmd/loup (CLI & Hook Runner)"]
    L6A["internal/hooks (Agent Bridge)"]
    L6B["internal/setup (Init / Doctor)"]
    L6C["internal/tune (Self-Tuning)"]
    L6D["internal/analytics (Survival / Entropy / Runs)"]

    L5A["internal/verify (Integrity Gate & Mutator)"]
    L5B["internal/docs (On-Demand Human Docs & loup ctx)"]
    L5C["internal/digest (Clustered Brief & Adapters)"]
    L5D["internal/review (Commit Triage Packet)"]
    L5E["internal/view (ASCII / Mermaid / Flow / Diff)"]
    L5F["internal/mapgen (Offline Interactive Map)"]
    L5G["internal/worktree (Semantic Conflicts)"]

    L4["internal/rules (TOML & ast-grep) + internal/docindex (KB & BM25)"]
    L3A["internal/graph (Export-Only CSR, PageRank, CBOR+Zstd Cache)"]
    L3B["internal/layout (Pure-Go Sugiyama Layout — 0 internal deps)"]
    L2["internal/astcore (202-Lang Pure-Go AST + .loup/languages)"]
    L1["internal/gitrepo + internal/config"]
    L0["internal/model (Shared Types & Exit Codes)"]

    L7 --> L6A & L6B & L6C & L6D & L5A & L5B & L5C & L5D & L5E & L5F & L5G
    L6A --> L5A
    L6C --> L6D
    L5A & L5B & L5D & L5E & L5F & L5G --> L3A
    L5E & L5F --> L3B
    L5A & L5B & L5F & L5G --> L4
    L4 --> L3A --> L2 --> L1 --> L0
```

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `loup init [--local\|--team] [--auto-wrap] [--full-hooks] [--skill] [--mcp] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--purge]]` | Zero-footprint local (default) or `--team` setup with silent archetype detection (Unity/Godot/Unreal/monorepo/web/backend/CLI), linter & design-system discovery, Single-Responsibility skill, and clean uninstall. |
| `loup ctx [--task "<intent>"] [--diff] [--impact\|--refs\|--trace] [--budget N] [file\|module\|file#Symbol\|file:line...]` | Pull-based bounded graph context, 1-shot caller impact (`--impact`), enclosing symbol lookup (`file:line`), batch AST symbol reads (`file#Symbol`), 1-hop callers (`--refs`), and call-chain traces (`--trace`). |
| `loup test [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N]` | Runs only diff-scoped paired tests via CSR symbol blast radius across monorepo packages directly via `exec.Command` (BaseRef wrapper verification, 1-line PASS / clustered Repair Brief + Strike-3 Pivot Brief). |
| `loup search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>"` | Incremental BM25F + trigram code/memory/doc search + `--ast` structural CST search (plus opt-in local loopback embeddings). |
| `loup check [range] [--staged\|--uncommitted] [--ingest <fmt>:<path>] [--adapters] [--fix] [--review] [--ci] [--mutate] [--worktrees] [--format text\|agent\|json\|sarif\|gitlab-codequality\|github-review]` | Deterministic verification control plane (anti-cheat, BaseRef policy & toolchain anti-tampering, Anti-AI-Slop & UI design-token drift, external scanner ingestion/baseline, `$0` GitHub inline PR reviews, isolated worktree diff mutation). |
| `loup wrap [discover \| recall <id>] [--budget N] [--sarif\|--junit\|--go-test-json\|--stdin\|-] -- <cmd> [args...]` | Runs test/build commands or read-only `git`/`gh`/`docker`/`kubectl` streams with 60–90% token compression, local zstd recall, Strike-3 Pivot Brief, and exact exit codes. |
| `loup remember "<text>" --for <path\|glob\|domain> [--kind invariant\|pitfall\|term\|decision\|convention] [--anchor <path#Sym>] \| --reverify <id> \| --supersede <id> \| --forget <id> \| --list \| --prune` | Merge-safe, AST-anchored institutional memory & domain glossary in `.loup/memory.jsonl` with automatic `[STALE]` signature-drift detection in `ctx`, `mcp`, and `check`. |
| `loup mcp [--allow-memory-write] [--allow-autofix]` | Optional 6-tool NDJSON stdio Micro-MCP server (`loup_context`, paginated `loup_symbol`, `loup_search`, `loup_impact`, `loup_verify`, `loup_memory`) with worktree collision warnings and zero background daemon. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--annotations] [--summary-out path] [--sarif-out path] [--fix-packet-out path] [--receipt-out path] [--docs-out dir]` | Single-pass CI gate emitting annotations, PR review packet, SARIF, Agent Fix Packet, cryptographic Verification Receipt, and optional artifact docs. |
| `loup baseline <capture [--base ref] [--repo] [--repo-kb] \| tighten>` | Snapshots existing advisories (or legacy repo-wide KB/boundary rules via `--repo`) into `.loup/baseline.json` (ratchet-only) and safely prunes resolved stateless entries. |
| `loup changed [--tests] [--base ref] [--format text\|json\|github-outputs\|github-matrix]` | Diff-scoped paired test file and test-command selection for fast CI and local verification. |
| `loup review [commit\|range] [--base ref] [--ci] [--format text\|json\|markdown]` | Self-contained commit triage packet with blockers, calibrated informational `Triage` (`routine \| quick-scan \| recommended`), `BEFORE -> AFTER` signature diffs, behavioral deltas, `CODEOWNERS`, and PageRank blast radius. |
| `loup kb <new\|list\|check> [args...]` | Manages and validates scoped Markdown KB notes (`docs/kb/`, `docs/adr/`, YAML frontmatter `applies_to`, `[[wikilinks]]`, symbol/path links). |
| `loup docs <audit [--strict] [--migrate [--apply]] \| show \| update \| check>` | Audits `AGENTS.md`/`CLAUDE.md`/skills for token bloat & stale refs (0 writes), migrates domain sections into `docs/kb/*.md`, or renders living human docs on demand. |
| `loup hook <install\|uninstall\|git-install\|pre\|post\|stop\|pre-compact\|session-start> [--agent claude\|codex\|cursor\|opencode\|gemini\|antigravity\|windsurf\|grok\|all]` | Installs and runs sub-20ms native agent hooks across 8 harnesses (0 ms on `Read`/`read_file`, Auto-Wrap, HEAD-trusted JIT invariants + Design Capsule, compaction restore, 3-strike loop breaker) plus local `pre-commit` (`git-install`). |
| `loup map [--diff <working\|range>] [--scope <domain>] [--max-domains N] [--open]` | Offline `file://`-safe interactive HTML/SVG Architecture & Metrics Studio (adaptive domain DAG, blast radius, Net-Token Balance, hook latency, tuning proposals). |
| `loup stats [--gain [--format text\|json\|markdown]] [--days N] [--open] [--record] [--export <path>] \| merge <files...>` | Honest Net-Token Balance Sheet with cumulative hook wall-time & 1-line `ROI Verdict`, per-phase/per-agent sub-ms hook latency (`hook-trace.tsv`), Top Rule Health, 14-day survival, hidden co-change, and scrubbed export/merge. |
| `loup tune [--proposals \| --apply id [--force] \| --dismiss id --reason why]` | Evidence-gated self-tuning with automatic 30-commit backtest safety gate (>20% hit rate refused unless `--force`) plus self-audit alerts for negative Net-Token balance or `PreToolUse p95 > 25ms`. |
| `loup doctor [--format text\|json]` | Unified read-only harness + root AI context audit (lockfiles, CI, local & global agent hooks, binary resolution, >800 LOC files, `local.toml` schema, `AGENTS.md`/`CLAUDE.md` hygiene). |
| `loup rule <test \| backtest [--last N] \| pack list\|install <name>>` | Validates declarative `.loup/rules/*.toml` and `.loup/sg-rules/*.yml`, backtests against git history, or installs curated rule packs. |
| `loup wt <list \| new <branch> [--base ref] [--copy-ignored] [--exec "<cmd>"] \| merge\|rm\|prune\|claim\|release>` | Parallel git worktree manager with semantic conflict detection, local hook/config propagation into sibling worktrees, and shared worktree-wide telemetry. |

### Stable Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Pass / Clean |
| `1` | Blocker finding(s) detected (CI gate failure) |
| `2` | Hook block (`loup hook pre\|post\|stop` — feeds `stderr` directly back to the agent) / Waiver required |
| `3` | Runtime, configuration, or usage error |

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
      - uses: seaG7/Loup/action@v0.3
        with:
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
```

---

## Security & Zero-Bypass Model

- **BaseRef Policy & Wrapper Trust:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, and `.loup/languages/*.{toml,scm}` are loaded from `BaseRef` / `HEAD` so a commit cannot weaken or disable its own verification gate; `loup test` verifies local wrappers (`./gradlew`, `./mvnw`, `phpunit`) and sibling wrapper configs against `BaseRef` before execution.
- **Unbypassable `HardBlocker`s:** Test deletion, assertion weakening, unconditional skips, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR`, and `LOCKFILE_HASH_TAMPERING` reject inline `// loup:allow`, `disabled_rules`, and `exclude_paths`.
- **Fail-Closed Offline Mode & Scrubbed Local Telemetry:** `LOUP_OFFLINE=1` or `offline = true` blocks all optional network calls (`--from-gh`, `phantom_package_check`). Local telemetry (`runs.jsonl`, `hook-trace.tsv`, and `loup stats --export`) automatically scrubs home paths, Bearer tokens, URI credentials, CLI secret flags, and API key prefixes.
- **Kernel-Confined File Reads & Ephemeral Worktrees:** Source snippets and `.loup/` writes use Go's `os.OpenRoot` (immune to symlink escape), and `--mutate` runs in a temporary detached `git worktree` (never modifying your working tree).

See [SECURITY.md](SECURITY.md), [BENCHMARKS.md](BENCHMARKS.md), and [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

---

## License

Licensed under the [Apache License 2.0](LICENSE).

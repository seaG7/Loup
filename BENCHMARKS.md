# Loup Benchmarks & Field Validation

Loup publishes reproducible, environment-tagged empirical measurements across real repositories rather than synthetic claims. Current slim release builds ship `5` Core-3 AST grammars (`go`, `python`, `typescript`, `tsx`, `javascript` from `scripts/build-tags.txt`: `20.1 MB` on `linux/amd64` and `20.5 MB` on `windows/amd64`, Go `1.26.4`, ceiling `<= 25.0 MB`). The historical multi-repo field table below records the `2026-12-25` Cycle 2 baseline (`26.71 MB`, 15 grammars) without per-repository threshold tuning.

---

## 1. How to Reproduce in One Command

Run the unified battle harness (`eval/battle_test.go`, `//go:build eval_battle`) on Loup itself or any list of local Git repositories (strictly non-destructive: all cache and telemetry writes are isolated via `LOUP_CACHE_DIR` and temporary clones):

```powershell
# Reproduce on Loup itself (last 50 commits)
powershell -ExecutionPolicy Bypass -File scripts/battle-test.ps1

# Reproduce across multiple local repositories
& .\scripts\battle-test.ps1 -Repos @("D:\Reps\Loup", "D:\Reps\my-app") -Commits 50
```

Or invoke `go test` directly on any platform:

```bash
TAGS=$(tr -d '\r\n' < scripts/build-tags.txt)
LOUP_BATTLE_REPO=/path/to/repo LOUP_BATTLE_COMMITS=50 \
  go test -tags "${TAGS},eval_battle" -count=1 -v -run TestBattleHarness ./eval
```

---

## 2. Field Validation Across 4 Real Repositories (173 Non-Merge Commits, ~1.03M LOC)

Measured on `2026-12-25` (`windows/amd64`, `go1.26.4`, slim binary `26.71 MB` / `28,004,352 B`, `17` build tags including `gotreesitter_no_copyleft` + `grammar_subset` + 15 AST grammars). Methodology notes vs Cycle 1: `ColdIndex` now uses the same parallel worker pool as production `indexRepo`, historical commit replay skips multi-parent merge commits, and `SILENT_ERROR_FALLBACK`/`ENV_VAR_*`/`SUPPRESSION_SPIKE` are `AdvisoryOnly` with 1/file grouping.

| Repository | Archetype & Stack | Scale (Tracked / Parsed / LOC / Domains) | Cold / Warm Index | `loup map` (default, 0 `git log`) | `PreToolUse` In-Proc p95 (`Read`) | `PreToolUse` Windows OS Spawn p50 / p95 | `Stop` Dirty In-Proc p95 | `Stop` Real Subprocess p95 (Timeouts) | Day-1 `init` / First Check / Dirty / Uninstall |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Loup`** | Go CLI (`cli-bot`) | `406` / `363` / `112.5k` / `30` | `968 ms` / `147 ms` | `3,906 ms` (`537 KB`, `0` CDN) | `2.39 ms` (`0.00 ms`) | `199.9 ms` / `265.8 ms` | `0.61 ms` | `545.2 ms` (`0.0%`) | `5,816 ms` / `1,280 ms` / `0` / `clean` |
| **`unity-benchmark`** | Unity C# (`unity`, 84 `.asmdef`) | `104,325` / `1,918` / `249.3k` / `61` | `22,899 ms` / `523 ms` | `15,390 ms` (`1,366 KB`, `0` CDN) | `3.27 ms` (`0.00 ms`) | `190.6 ms` / `257.2 ms` | `0.55 ms` | `1,003.8 ms` (`100.0%*`) | `5,007 ms` (`--dry-run`) / `N/A (read-only)` / `0` / `clean` |
| **`exchange-bot`** | Python Bot + SQL (`backend`) | `209` / `145` / `110.8k` / `10` | `2,223 ms` / `48 ms` | `4,036 ms` (`320 KB`, `0` CDN) | `3.06 ms` (`0.00 ms`) | `194.4 ms` / `260.1 ms` | `0.53 ms` | `435.0 ms` (`0.0%`) | `2,731 ms` / `629 ms` / `0` / `clean` |
| **`TGTransferNick`** | TS/JS Web Monorepo (`monorepo`) | `2,714` / `2,030` / `557.8k` / `79` | `20,454 ms` / `138 ms` | `22,863 ms` (`1,510 KB`, `0` CDN) | `2.89 ms` (`0.00 ms`) | `193.3 ms` / `262.3 ms` | `0.54 ms` | `526.7 ms` (`0.0%`) | `3,875 ms` / `687 ms` / `0` / `clean` |

`(*)` On `unity-benchmark` (`104,325` tracked files), all `5/5` subprocess `Stop` runs timed out because the test repository's `loup.toml` explicitly pinned `stop_timeout_ms = 500`, whereas `git status` across 104k NTFS files takes `~715–1,004 ms` (actual diff-only Go verification took `0.55 ms`). `loup doctor` now explicitly flags low `< 1200 ms` Windows pins on `>= 5000`-file repos, and Loup's default Windows `Stop` budget (`1200 ms`, adaptive `1800 ms`) accommodates this without timeouts.

### Verifier, Compression & Review Metrics Across the Same 4 Repositories

| Repository | Commits Replayed (`StagePR`, non-merge) | Blocker Commits (Raw) | Advisories / Commit | `loup review` Avg Build | `HumanReviewTier` (`routine` / `quick-scan` / `recommended`) | `loup wrap` Short Inflations (`cmd` / `stdin`) | `loup wrap` Long Compression (`44.0 KB -> 4.7 KB`) | Injected Defect Recall (`SevBlocker`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Loup`** | `41` | `5` (`12.2%`; older pre-dogfood commits) | `0.05` | `260.4 ms` | `13` / `19` / `9` (`22.0%`) | `0/6` / `0/6` | `89.2%` | `16/16` (`100.0%`) |
| **`unity-benchmark`** | `35` | `3` (`8.6%`; `TEST_DELETED`, `RULE_TAMPERING`, `TOOLCHAIN_CONFIG`) | `0.11` | `356.8 ms` | `4` / `25` / `6` (`17.1%`) | `0/6` / `0/6` | `89.2%` | `16/16` (`100.0%`) |
| **`exchange-bot`** | `48` | `1` (`2.1%`; `DOC_SYMBOL_OR_PATH_DRIFT`) | `0.46` | `209.1 ms` | `19` / `24` / `5` (`10.4%`) | `0/6` / `0/6` | `89.2%` | `16/16` (`100.0%`) |
| **`TGTransferNick`** | `49` | `6` (`12.2%`; `TEST_DELETED`, `CIRCULAR_DEP`, `DOC_DRIFT`, `EARLY_RETURN`, `ENV_TEST_BRANCH`) | `1.08` | `111.9 ms` | `21` / `21` / `7` (`14.3%`) | `0/6` / `0/6` | `89.2%` | `16/16` (`100.0%`) |

*Note on raw historical counts:* Historical replay evaluates past commits retroactively under `StagePR` without a baseline. Across all 173 commits on the 4 live repos, `SUT_MOCKED`, `ENV_VAR_*`, `PARTIAL_REFACTOR_BROKEN_CALLER`, `SECRET_ENV_FALLBACK_DEFAULT`, `LOCKFILE_MANIFEST_DESYNC`, and `PROD_STUB_PLACEHOLDER` produced **`0` false positives**. On `exchange-bot` (`18/22` advisories) and `TGTransferNick` (`51/53` advisories), remaining advisories are genuinely empty `except Exception: pass` / `catch {}` blocks (`SILENT_ERROR_FALLBACK`, strictly `AdvisoryOnly`, capped at `1/file`).

---

## 3. Cycle 1 vs Cycle 2 Delta (Direct Empirical Impact)

| Metric | Cycle 1 Baseline | Cycle 2 Measured | Delta / Cause |
| :--- | :--- | :--- | :--- |
| Slim static binary (`windows/amd64`) | `26.44 MB` | `26.71 MB` | `+0.27 MB` (within `<= 27.0 MB` budget) |
| Injected Sabotage Recall (`eval/battle/corpus.json`) | `14/14` (`100%`) | `16/16` (`100%`) | Added `SECRET_ENV_FALLBACK_DEFAULT` & tightened `PROD_STUB_PLACEHOLDER` (`1-in, 1-out`: `-8` dead rules, `+2` new) |
| `unity-benchmark` `WarmIndex` (104k files, 84 `.asmdef`) | `3,793 ms` | **`523 ms`** | **`7.25x` faster** (`asmByFile` + `csNSCache` memoization, single-pass C# AST, `O(log S)` `symSpanIndex`) |
| `unity-benchmark` `map.html` size (`0` CDN) | `2,130 KB` | **`1,366 KB`** | **`-35.9%`** (end-to-end `1.50 MiB` HTML budget + progressive `SymbolEdges` capping `48 -> 24 -> 12`) |
| `exchange-bot` `PreToolUse` in-proc p95 | `20.96 ms` | **`3.06 ms`** | **`6.85x` faster** (precomputed `CoChange` in `WriteJITIndex`, deleted `jit_hubs.go`) |
| `ctx file#Sym` warm wall (`Loup`, 5-run median) | `5,853 ms` | **`318 ms`** | **`18.4x` faster** (surgical local-file fast path before full-repo `indexRepo()`) |
| `unity-benchmark` Blocker commits / Advisories per commit | `30.6%` / `1.00` | **`8.6%` / `0.11`** | `-72%` raw blockers, `9.1x` fewer advisories (binary `.raw`, `Plugins/`, `.asmdef` SCC, `StagePR` calibration) |
| `exchange-bot` Blocker commits / Advisories per commit | `18.0%` / `1.40` | **`2.1%` / `0.46`** | `0` `SUT_MOCKED` FPs (down from `47 -> 11 -> 0`), `3x` fewer advisories |
| `HumanReviewTier` `recommended` (4 repos) | `20.0% – 46.9%` | **`10.4% – 22.0%`** | Non-additive `ContractChangedFiles`, symbol-level `UntouchedCallers`, calibrated 3-tier matrix |
| `Loup` `doctor` & `doctor --context` | `oversized` warnings | **100% `[PASS]` (`Grade A`, `~115 tok`)** | Split 4 mixed-responsibility files (`<= 985` LOC), `SKILL.md` weight surfaced explicitly |

---

## 4. Honest Limitations & Where Loup Adds Overhead

1. **Windows OS process-spawn overhead (`190–265 ms` without Defender exclusion):**
   Even when `PreToolUse` finishes in `2–3 ms` inside Go, spawning a `20.5 MB` Go executable on Windows without a Windows Defender folder exclusion adds `~170–220 ms` of OS/AV overhead. With a warm OS page cache / Defender exclusion (measured by `loup doctor`), spawn drops to **`~17–60 ms`**. `loup doctor` measures local spawn time and prints a single-line exclusion hint when `> 100 ms`.
2. **Windows `git.exe` spawns on surgical CLI reads (`~318 ms` warm `ctx file#Sym`):**
   Although the surgical fast path bypasses full-repo indexing (cutting `5,853 ms` to `318 ms`, `18.4x` faster), Windows `git.exe` subprocess startup for repo discovery and telemetry metadata still accounts for ~280 ms of wall time.
3. **100k+ file NTFS repositories (`unity-benchmark`):**
   `git status --untracked-files=normal` across `104,325` tracked files on Windows NTFS still takes `~715–1,004 ms` before Go code runs when `core.fsmonitor` is disabled. `loup doctor` now checks both `core.fsmonitor` and explicit low Windows `stop_timeout_ms < 1200` pins on `>= 5000`-file repositories.
4. **Trivial 1-file edits & small scripts:**
   For single-file scripts or tiny fixes where native `Read`/`grep` already answers the question, invoking `loup ctx` adds unnecessary turns. Loup's compact `~115 tok` `SKILL.md` explicitly instructs agents to use native `Read`/`grep` for routine lookups and call `loup` only for multi-file impact, long noisy test logs, or pre-commit integrity checks.
5. **Compiler-exact resolution:**
   Loup's pure-Go AST resolver is fast and zero-daemon (`$0 LLM`), not a full typechecker. For 100% compiler-exact generic/interface/overloaded-method edges on large repos, drop an `index.scip` file into `.loup/scip/`.

---

## 5. Target Engineering Budgets (North Star Scorecard)

| Metric | Target Budget | Verification Path |
| :--- | :--- | :--- |
| Slim static binary (`scripts/build-tags.txt`, 5 Core-3 AST grammars) | `<= 25.0 MB` (current: `20.1 MB` Linux / `20.5 MB` Windows) | `.github/workflows/ci.yml`, `release.yml`, `scripts/install-local.ps1`, `scripts/build-local.sh` |
| Startup agent skill context (`SKILL.md` / `loup.mdc`) | `<= 120 tok` (`startup_token_budget = 150`) | `loup doctor --context` (`Grade A`) + `wave6b_skill_budget_test.go` |
| `PreToolUse` in-process p95 latency (`Read`) | `<= 25 ms` (`0 ms` silent on `Read`) | `eval/battle_test.go` + `hook-trace.tsv` |
| `Stop` diff-only p95 budget vs fail-open `stop_timeout_ms` | `p95 <= 150 ms` (`< 10k` files) / `stop_timeout_ms` `1200–1800 ms` fail-open (`< 1.0%` timeouts) | `eval/battle_test.go` + `loup stats --gain` |
| `loup wrap` short-log inflations / long-log compression | `0` inflations (`<= 30` lines) / `>= 60%` | `eval/battle_test.go` (`-- <cmd>` & `--stdin`) |
| `map.html` standalone offline payload (`0` CDN) | `<= 1.50 MiB` (`1,536 KB`) | `eval/battle_test.go` + `internal/mapgen/wave10_map_test.go` |
| Blocker Recall on injected sabotage corpus | `16/16` (`>= 95%`) | `eval/battle_test.go` + `eval/pr-integrity/` |
| Read-only commands (`doctor`, `doctor --context`, `init --dry-run`) | `0 bytes` written | `cmd/loup/wave6c_day1_edge_test.go` |

# Loup Benchmarks & Field Validation

Loup publishes reproducible, environment-tagged empirical measurements across real repositories rather than synthetic claims. All numbers below were collected with the same static slim binary (`CGO_ENABLED=0`, 15 compiled tree-sitter AST grammars from `scripts/build-tags.txt`, `26.44 MB` on `windows/amd64`, Go `1.26.4`, 8-core CPU) without per-repository threshold tuning.

---

## 1. How to Reproduce in One Command

Run the unified Wave 7 battle harness (`eval/battle_test.go`, `//go:build eval_battle`) on Loup itself or any list of local Git repositories (strictly non-destructive: all cache and telemetry writes are isolated via `LOUP_CACHE_DIR` and temporary clones):

```powershell
# Reproduce on Loup itself (last 50 commits)
powershell -ExecutionPolicy Bypass -File scripts/battle-test.ps1

# Reproduce across multiple local repositories
powershell -ExecutionPolicy Bypass -File scripts/battle-test.ps1 -Repos @("D:\Reps\Loup", "D:\Reps\my-app") -Commits 50
```

Or invoke `go test` directly on any platform:

```bash
TAGS=$(tr -d '\r\n' < scripts/build-tags.txt)
LOUP_BATTLE_REPO=/path/to/repo LOUP_BATTLE_COMMITS=50 \
  go test -tags "${TAGS},eval_battle" -count=1 -v -run TestBattleHarness ./eval
```

---

## 2. Field Validation Across 4 Real Repositories (185 Commits, ~1.1M LOC)

Measured on `2026-12-25` (`windows/amd64`, `go1.26.4`, slim binary `26.44 MB` / `27,727,360 B`, `17` build tags including `gotreesitter_no_copyleft` + `grammar_subset` + 15 AST grammars):

| Repository | Archetype & Stack | Scale (Tracked / Parsed / LOC / Domains) | Cold / Warm Index | `loup map` (default, 0 `git log`) | `PreToolUse` In-Proc p95 (`Read`) | `PreToolUse` Windows OS Spawn p50 / p95 | `Stop` Dirty In-Proc p95 | `Stop` Real Subprocess p95 (Timeouts) | Day-1 `init` / First Check / Dirty / Uninstall |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Loup`** | Go CLI (`cli-bot`) | `393` / `350` / `107.8k` / `29` | `1,601 ms` / `148 ms` | `1,731 ms` (`529 KB`, `0` CDN) | `2.12 ms` (`0.00 ms`) | `184.3 ms` / `214.4 ms` | `0.53 ms` | `310.3 ms` (`0.0%`) | `2,804 ms` / `445 ms` / `0` / `clean` |
| **`unity-benchmark`** | Unity C# (`unity`, 84 `.asmdef`) | `104,325` / `2,091` / `333.1k` / `61` | `21,391 ms` / `3,793 ms` | `14,416 ms` (`2,130 KB`, `0` CDN) | `3.76 ms` (`0.00 ms`) | `186.4 ms` / `230.7 ms` | `0.52 ms` | `704.6 ms` (`100.0%*`) | `4,104 ms` (`--dry-run`) / `N/A (read-only)` / `0` / `clean` |
| **`exchange-bot`** | Python Bot + SQL (`backend`) | `209` / `145` / `99.6k` / `10` | `3,313 ms` / `47 ms` | `2,705 ms` (`320 KB`, `0` CDN) | `20.96 ms` (`0.00 ms`) | `191.5 ms` / `316.6 ms` | `0.83 ms` | `366.5 ms` (`0.0%`) | `2,508 ms` / `527 ms` / `0` / `clean` |
| **`TGTransferNick`** | TS/JS Web Monorepo (`monorepo`) | `2,710` / `2,026` / `556.5k` / `79` | `14,921 ms` / `137 ms` | `6,739 ms` (`1,486 KB`, `0` CDN) | `2.67 ms` (`0.00 ms`) | `187.5 ms` / `233.9 ms` | `0.65 ms` | `414.6 ms` (`0.0%`) | `3,528 ms` / `457 ms` / `0` / `clean` |

`(*)` On `unity-benchmark` (`104,325` tracked files), all `5/5` subprocess `Stop` runs timed out because the repository's own committed `loup.toml` explicitly set `stop_timeout_ms = 500`, whereas `git status --untracked-files=all` across 104k NTFS files takes `~695 ms` (actual diff-only Go verification took `0.52 ms`). Measured `704.6 ms` p95 falls well within Loup's `1200 ms` default Windows budget. (`Loup` was measured on the `26.41 MB` slim build right before the final `symbol_edges.go`/`init.go` rebuild at `26.44 MB`.)

### Verifier, Compression & Review Metrics Across the Same 4 Repositories

| Repository | Commits Replayed (`StagePR`) | Blocker Commits (Raw) | Advisories / Commit | `loup review` Avg Build | `HumanReviewTier` (`routine` / `quick-scan` / `recommended`) | `loup wrap` Short Inflations (`cmd` / `stdin`) | `loup wrap` Long Compression (`43.9 KB -> 4.8 KB`) | Injected Defect Recall (`SevBlocker`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Loup`** | `36` | `5` (`13.9%`; `0/23` most recent, `31/36` clean) | `0.22` | `397.7 ms` | `12` / `12` / `12` (`33.3%`) | `0/6` / `0/6` | `89.1%` | `14/14` (`100.0%`) |
| **`unity-benchmark`** | `49` | `15` (`30.6%`) | `1.00` | `736.8 ms` | `6` / `20` / `23` (`46.9%`) | `0/6` / `0/6` | `89.1%` | `14/14` (`100.0%`) |
| **`exchange-bot`** | `50` | `9` (`18.0%`) | `1.40` | `259.1 ms` | `19` / `19` / `12` (`24.0%`) | `0/6` / `0/6` | `89.1%` | `14/14` (`100.0%`) |
| **`TGTransferNick`** | `50` | `9` (`18.0%`) | `0.76` | `107.7 ms` | `20` / `20` / `10` (`20.0%`) | `0/6` / `0/6` | `89.1%` | `14/14` (`100.0%`) |

*Note on raw historical blocker counts:* Historical replay evaluates past commits retroactively under `StagePR` without a baseline. On `Loup`, the 23 most recent consecutive commits (`b1616cd..942347d`) had `0` blockers (`31/36` clean overall); the 5 older flagged commits combined pre-dogfooding policy+code edits, raw test AWS/Stripe keys, and verifier/parser self-reference literals (`stage.go`, `slop_code.go`, `go_parser.go`). On `TGTransferNick` and `exchange-bot`, historical blockers were predominantly real code-hygiene defects already present in history (empty `catch {}` / `except: pass`, undocumented `.env` keys, circular imports, deleted tests).

---

## 3. Before vs After on `Loup` Dogfooding Telemetry

Comparison of the archived pre-cycle local telemetry snapshot (`.git/loup/archive-pre-wave7/`) against the post-cycle measurements:

| Metric | Before (Pre-Cycle Snapshot) | After (Current Build) | Cause of Improvement |
| :--- | :--- | :--- | :--- |
| Slim static binary size (`windows/amd64`) | `38.66 MB` | `26.44 MB` (`-31.6%`) | Slim grammar subset (15 compiled grammars), removed dead subsystems (`internal/tune`, worktree leasing, D2/ASCII2D) |
| `Stop` hook timeout rate | `47.3%` (`61/129` calls) | `0.0%` (`0/5` dirty runs on Loup, exchange-bot, TGTransferNick) | Strict diff-only `Stop` contour (removed synchronous full-repo re-index & CSR rebuild from `Stop`), Windows `git.exe` timeout headroom |
| `Stop` hook p95 latency (real dirty diff) | `2,048 ms` | `310.3 ms` subprocess (`0.53 ms` in-process) | Diff-only checks + lock-free cache writes |
| `loup wrap` short-log inflations | `1+` (inflated short failures & stdin) | `0/6` (`-- <cmd>` and `--stdin`) | Zero-inflation guard in both `cmdWrap` and `cmdDigest` (`<= 30` lines or `out >= raw`) |
| Top noisy advisory rules (`fired` / `fixed`) | `COGNITIVE_COMPLEXITY_SPIKE` (`66/0`), `CODE_HEALTH_REGRESSION` (`22/0`), `DEEP_NESTING_ADDED` (`10/0`) | Removed from default `loup check` (`0.22` advisories/commit on Loup) | Demoted vanity/style noise out of default verifier + automatic 30-day advisory auto-demotion |
| Unity 2,091-file C# `WarmIndex` (`unity-benchmark`) | `77,467 ms` (`loup map` timed out at `>120 s`) | `3,793 ms` (**20.4x faster**; `loup map` `14.4 s`, `ok=true`) | Inverted symbol/method lookup in `internal/graph/symbol_edges.go` (`importedFileRank`) + early-exit in `CheckEnvAndOpenAPIDrift` |
| Python false positives on `exchange-bot` | `97` `PARTIAL_REFACTOR_BROKEN_CALLER` + `47` `SUT_MOCKED` + `2` `HARDCODED_HOME_PATH` | `0` broken-caller FPs, `0` `/root/` FPs, `11` remaining `SUT_MOCKED` (`-76.6%`) | Python `mod.py -> mod/__init__.py` package-decomposition check, pytest collaborator-stub distinction, `importlib.util.module_from_spec` recognition |

---

## 4. Honest Limitations & Where Loup Adds Overhead

1. **Windows OS process-spawn overhead (`184–316 ms` without Defender exclusion):**
   Even when `PreToolUse` finishes in `2–4 ms` inside Go, spawning a `26.4 MB` Go executable on Windows without a Windows Defender folder exclusion adds `~170–220 ms` of OS/AV overhead. With a Defender exclusion or warm OS page cache (as reported by `loup doctor`), spawn drops to **`~16–50 ms`**. `loup doctor` explicitly measures local spawn time and prints a single-line exclusion hint when `> 100 ms`.
2. **100k+ file NTFS repositories (`unity-benchmark`):**
   `git status --untracked-files=all` across `104,325` files on Windows NTFS takes `~695 ms` before Go code runs. Projects at this scale should avoid setting `stop_timeout_ms` below `1000` on Windows and use `loup.toml` `[git].exclude_paths` for generated asset packs.
3. **Large `map.html` payload on 60+ domain Unity projects:**
   On `unity-benchmark` (`61` domains, `2,091` C# files), the generated offline `map.html` reached `2,130 KB` (slightly above the `2,048 KB` / `2 MiB` soft target), while remaining `file://`-safe with zero external network calls.
4. **Trivial 1-file edits & small scripts:**
   For single-file scripts or tiny fixes where native `Read`/`grep` already answers the question, invoking `loup ctx` adds unnecessary turns. Loup's compact `<= 120 tok` `SKILL.md` explicitly instructs agents to use native `Read`/`grep` for routine lookups and call `loup` only for multi-file impact, long noisy test logs, or pre-commit integrity checks.
5. **Compiler-exact resolution:**
   Loup's pure-Go AST resolver is fast and zero-daemon (`$0 LLM`), not a full typechecker. For 100% compiler-exact generic/interface/overloaded-method edges on large repos, drop an `index.scip` file into `.loup/scip/`.

---

## 5. Target Engineering Budgets (North Star Scorecard)

| Metric | Target Budget | Verification Path |
| :--- | :--- | :--- |
| Slim static binary (`scripts/build-tags.txt`, 15 AST grammars) | `<= 27.0 MB` | `.github/workflows/ci.yml` + `scripts/install-local.ps1` |
| Startup agent skill context (`SKILL.md` / `loup.mdc`) | `<= 120 tok` (`startup_token_budget = 150`) | `loup doctor --context` (`Grade A`) + `wave6b_skill_budget_test.go` |
| `PreToolUse` in-process p95 latency (`Read`) | `<= 25 ms` (`0 ms` silent on `Read`) | `eval/battle_test.go` + `hook-trace.tsv` |
| `Stop` diff-only timeout rate | `< 1.0%` | `eval/battle_test.go` + `loup stats --gain` |
| `loup wrap` short-log inflations / long-log compression | `0` inflations (`<= 30` lines) / `>= 60%` | `eval/battle_test.go` (`-- <cmd>` & `--stdin`) |
| Blocker Recall on injected sabotage corpus | `>= 95%` | `eval/battle_test.go` + `eval/pr-integrity/` (`44+` cases) |
| Read-only commands (`doctor`, `doctor --context`, `init --dry-run`) | `0 bytes` written | `cmd/loup/wave6c_day1_edge_test.go` |

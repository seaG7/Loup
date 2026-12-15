# Loup Benchmarks & Reproducibility Guide

Loup publishes reproducible, environment-tagged benchmarks instead of subjective speed claims.

## How to Reproduce Locally

Run the built-in benchmark harness against Loup itself or any local OSS repository (`LOUP_BENCH_REPO`):

```bash
# Benchmark on Loup's own repository
go test -tags "gotreesitter_no_copyleft bench_oss" -count=1 -v -run TestOSSBenchmarkHarness ./eval

# Benchmark on any external OSS repository (e.g. small ~200 files, medium ~2k files, large ~10k files)
LOUP_BENCH_REPO=/path/to/oss-repo go test -tags "gotreesitter_no_copyleft bench_oss" -count=1 -v -run TestOSSBenchmarkHarness ./eval
```

## Measured Baseline (`Loup` Self-Benchmark)

Measured via `TestOSSBenchmarkHarness` (`go1.26.4 windows/amd64`, `-tags "gotreesitter_no_copyleft bench_oss"`, cold index + 30-file `PreToolUse` sample):

| Metric | Measured Value | Target Budget |
| :--- | :--- | :--- |
| Repository scale | `325 files` (`293 parsed` Go/JS/TOML/YAML/MD) | — |
| Cold full-repo AST index + CSR graph build | `1,794 ms` | `< 3,000 ms` |
| `PreToolUse` first-edit latency (`p50`) | `2.65 ms` | `< 20 ms` |
| `PreToolUse` warm repeat-edit latency (`p50` / `p95`) | `0.64 ms` / `2.13 ms` | `< 20 ms` |
| Synthetic 2,000-file `WriteJITIndex` (`TestSpec14B_WriteJITIndexLinearScale2000Files`) | `~20 ms` | `< 500 ms` |
| Clustered test log compression (`digest.ParseRawLog`, 200 repeated Go failures) | `98.4%` | `60–95%+` |

## Target Engineering Budgets

| Metric | Target | Enforcement Mechanism |
| :--- | :--- | :--- |
| `PreToolUse` hook p95 latency (warm) | `< 20 ms` | Pure-Go `OpenFast`, SHA-keyed caches, 0-token-silent default |
| `PostToolUse` hook p95 latency | `< 35 ms` | Single-pass LCS diff + 0%-FP mechanical checks only |
| `Stop` hook p95 latency (warm) | `< 150 ms` | Cooperative `stop_timeout_ms` cancellation + diff-only fail-open fallback |
| `loup docs audit` latency & writes | `< 200 ms`, `0 bytes` | Read-only filesystem path (works outside git, never writes `.git/loup`) |
| `loup wrap` / `loup digest` log compression | `60–95%` | Failure clustering + deduplicated stack snippets |
| Historical Blocker False-Positive Rate | `< 1%` | Verified via `loup rule backtest --last 50` and `eval/` corpora |

# Loup Benchmarks & Reproducibility Guide

Loup publishes reproducible, hardware-tagged benchmarks instead of subjective speed claims.

## How to Reproduce Locally

Run the built-in benchmark harness against Loup itself or any local OSS repository (`LOUP_BENCH_REPO`):

```bash
# Benchmark on Loup's own repository
go test -tags "gotreesitter_no_copyleft bench_oss" -v -run TestOSSBenchmarkHarness ./eval

# Benchmark on any external OSS repository (e.g. small ~200 files, medium ~2k files, large ~10k files)
LOUP_BENCH_REPO=/path/to/oss-repo go test -tags "gotreesitter_no_copyleft bench_oss" -v -run TestOSSBenchmarkHarness ./eval
```

## Target Engineering Budgets

| Metric | Target | Enforcement Mechanism |
| :--- | :--- | :--- |
| `PreToolUse` hook p95 latency (warm) | `< 20 ms` | Pure-Go `OpenFast`, SHA-keyed caches, 0-token-silent default |
| `PostToolUse` hook p95 latency | `< 35 ms` | Single-pass LCS diff + 0%-FP mechanical checks only |
| `Stop` hook p95 latency (warm) | `< 150 ms` | Cooperative `stop_timeout_ms` cancellation + diff-only fail-open fallback |
| `loup docs audit` latency & writes | `< 200 ms`, `0 bytes` | Read-only filesystem path (works outside git, never writes `.git/loup`) |
| `loup wrap` / `loup digest` log compression | `60–95%` | Failure clustering + deduplicated stack snippets |
| Historical Blocker False-Positive Rate | `< 1%` | Verified via `loup rule backtest --last 50` and `eval/` corpora |

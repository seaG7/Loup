# Contributing to Loup

Thank you for your interest in contributing to **Loup**!

## Core Engineering Laws

Every change to Loup must uphold these non-negotiable architectural invariants:

1. **Zero-Daemon, Pure-Go (`CGO_ENABLED=0`), $0 LLM:** Loup runs as a single static binary with 0 MB idle RAM and zero mandatory LLM API calls.
2. **8-Layer Acyclic Package DAG:** Self-enforced by [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml). Layer 5 packages (`verify`, `docs`, `view`, `review`, `digest`, `worktree`) stay mutually independent and never import Layers 6–7 (`analytics`, `tune`, `setup`, `hooks`, `cmd`).
3. **File Health (< 800 LOC):** Keep every `.go` source file under 800 LOC (verified by `loup doctor`).
4. **Offline by Default (`LOUP_OFFLINE=1`):** No unexpected network egress. Opt-in network features (`--from-gh`, `phantom_package_check = true`) must fail closed when `LOUP_OFFLINE=1` or `offline = true`.
5. **BaseRef Trust Model:** Verification policies (`loup.toml`, `.loup/rules/`, `.loup/sg-rules/`, `.loup/languages/`) are always loaded from `BaseRef` / `HEAD`, never untrusted working-tree edits.

## Local Development

```bash
# Run vet and full test suite (all 202 permissive grammars)
go vet -tags gotreesitter_no_copyleft ./...
go test -tags gotreesitter_no_copyleft -count=1 ./...

# Build static binary
CGO_ENABLED=0 go build -tags gotreesitter_no_copyleft -trimpath -ldflags="-s -w -buildid=" -o loup ./cmd/loup

# Verify Loup with its own self-checks
./loup doctor
./loup rule test
./loup kb check
./loup docs audit
./loup check --explain --no-record
```

## Pull Request Checklist

- [ ] `go vet -tags gotreesitter_no_copyleft ./...` passes with 0 warnings.
- [ ] `go test -tags gotreesitter_no_copyleft -count=1 ./...` passes (all unit, E2E, and `eval/` suites).
- [ ] `loup doctor` reports `[PASS] oversized_files`.
- [ ] `loup rule test` passes all embedded DAG rule fixtures.
- [ ] `loup kb check` and `loup docs audit` pass (`Grade A`, 0 broken links) and `loup check --explain --no-record` passes with 0 blockers.
- [ ] Every security or anti-cheat fix includes a regression test.

# Contributing to Loup

Thank you for your interest in contributing to **Loup**!

## Core Engineering Laws

Every change to Loup must uphold these non-negotiable architectural invariants (see [`docs/PRODUCT-NORTH-STAR.md`](docs/PRODUCT-NORTH-STAR.md)):

1. **Zero-Daemon, Pure-Go (`CGO_ENABLED=0`), $0 LLM:** Loup runs as a single static binary (`<= 25 MB` slim Core-3 build) with 0 MB idle RAM and zero mandatory LLM API calls.
2. **8-Layer Acyclic Package DAG:** Self-enforced by [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml). Layer 5 packages (`verify`, `docs`, `view`, `mapgen`, `review`, `digest`, `worktree`, `index`) stay mutually independent and never import Layers 6–7 (`analytics`, `setup`, `hooks`, `cmd`).
3. **File Size Hygiene:** Soft guideline `<= 800 LOC` without artificial fragmentation (`loup doctor` flags files `> 1000 LOC`).
4. **Offline by Default (`LOUP_OFFLINE=1`):** No unexpected network egress. Opt-in network features (`loup wrap --from-gh`, `phantom_package_check = true`) must fail closed when `LOUP_OFFLINE=1` or `offline = true`.
5. **BaseRef Trust Model:** Verification policies (`loup.toml`, `.loup/rules/`, `.loup/sg-rules/`, `.loup/languages/`) are always loaded from `BaseRef` / `HEAD`, never untrusted working-tree edits.
6. **Core-3 Focus + Universal Control Plane:** Native AST, call graph, and test anti-cheat stay focused on Go, TypeScript/JavaScript (incl. TSX + `.vue`/`.svelte`), and Python (plus pure-Go SQL migration parsing). Non-Core-3 languages use the Universal Control Plane, `index.scip`, declarative `.loup/languages/*`, and external adapters (`[[adapters]]` / `--ingest`).

## Local Development

```bash
# Run vet and test suite with Core-3 slim tags (canonical release binary)
BUILD_TAGS=$(tr -d '\r\n' < scripts/build-tags.txt)
go vet -tags "$BUILD_TAGS" ./...
go test -tags "$BUILD_TAGS" -count=1 ./...

# Also verify default non-subset tag parity
go vet -tags gotreesitter_no_copyleft ./...

# Build static slim binary (<= 25 MB)
bash scripts/build-local.sh
# or on Windows:
# powershell -ExecutionPolicy Bypass -File scripts/install-local.ps1

# Verify Loup with its own self-checks
./loup doctor
./loup check rule test
./loup kb check
./loup doctor --context
./loup check --explain --no-record
```

## Pull Request Checklist

- [ ] `go vet` and `go test -count=1 ./...` pass under `scripts/build-tags.txt` (canonical slim Core-3 build), and `go vet -tags gotreesitter_no_copyleft ./...` passes.
- [ ] Slim binary stays `<= 25.0 MB` across Linux, Windows, and macOS, and `scripts/build-tags.txt` stays synced with `.goreleaser.yml`.
- [ ] `loup check rule test` passes all embedded DAG rule fixtures.
- [ ] `loup kb check` and `loup doctor --context` pass (`Grade A`, 0 broken links) and `loup check --explain --no-record` passes with 0 blockers.
- [ ] Every security or anti-cheat fix includes a regression test.

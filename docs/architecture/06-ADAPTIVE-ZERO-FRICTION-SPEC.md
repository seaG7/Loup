# 06 — Adaptive Zero-Friction Architecture Specification (Wave 12)

> **Status:** Approved (Post-Red-Team Spec Revision v2)  
> **Scope:** Cross-cutting redesign of Loup's 3-tier override model, false-positive elimination, risk-tiered 4-stage verification, fingerprint baseline ratchet, zero-churn adaptive documentation, `loup docs audit`, change-centric `loup review`, low-friction hooks, and single-pass `loup ci`.  
> **Constraints:** Pure Go (`CGO_ENABLED=0`), strict 8-layer acyclic DAG (`.loup/rules/loup-dag.toml`), every non-test `.go` file `<= 800 LOC`, zero background daemons, zero external LLM calls, zero external CDNs, 100% `eval/pr-integrity` + `eval/docs-roi` + `eval/adapt-analytics` recall preserved.

---

## 1. Design Principles & Non-Negotiable Invariants

1. **Zero Friction on Prototype / Hook Inner Loop; Exact Parity Between `loup check` and CI.**
   - `loup hook stop` runs fast **Stage 0 (`local`)** inner-loop checks (`< 500ms`) and never traps agents in mid-edit single-file false stops.
   - Manual `loup check` defaults to **Stage 1 (`pr`)** so developers NEVER hit "passes locally, fails in CI" surprises.
   - High-risk diffs (auth, billing, SQL migrations, high-fan-in contract breaks, trunk merges, release tags) escalate automatically with zero YAML boilerplate.
2. **Never Degrade AI Agents (ETH Zurich `arXiv:2602.11988` / IFScale / Context Rot).**
   - Startup AI context stays `<= 600` tokens (`0` on `<30`-file prototypes), containing **only** non-inferable facts (commands, active rules, KB index, pull pointer to `loup ctx`).
   - Symbol dumps are NEVER injected unconditionally into startup context — always pulled on demand via `loup ctx <target>`.
3. **Zero Git Merge-Conflict Churn by Default.**
   - Derived structural docs live in ephemeral `<git-dir>/loup/docs/` by default (`docs.output_mode = "ephemeral"`).
   - In `ephemeral` mode, `AGENTS.md`/`CLAUDE.md` pointers point to **CLI commands** (`loup ctx`, `loup docs show`), NEVER to `.git/` paths (which agent file sandboxes ignore and worktrees relocate).
   - Existing repos with tracked `docs/loup/` auto-preserve `"committed"` mode (with churn-proofing!) when `output_mode` is omitted so committed docs never silently rot.
4. **3-Tier Policy-Override Boundary (Separating Human Config from AI Inline Comments).**
   - **`HardBlocker: true` (Tier A — 7 rules):** Immune to `disabled_rules`, `[scopes]`, `// loup:allow`, and `baseline.json`; overridable only via commit-bound `LOUP_ALLOW_ONCE=<RULE>@<SHA>`.
   - **`NoInlineWaiver: true` (Tier B — test integrity & security anti-cheat):** Respects human-approved `BaseRef` `disabled_rules`, `[scopes] = "advisory"`, and `baseline.json`, **but rejects untrusted AI-written inline `// loup:allow` comments**!
   - **Standard Configurable (Tier C):** Respects `disabled_rules`, `[scopes]`, `baseline.json`, AND inline `// loup:allow <RULE> <reason>` (guarded against rot by `UNUSED_LOUP_ALLOW`).
5. **Human Comprehension Is the Flagship Output.**
   - `loup review` (and `loup ci` Job Summary) delivers a deterministic Change-Centric Walkthrough: Risk Score, DORA batch warning, Behavioral vs. Mechanical LOC split, guided reading order, untouched 1-hop caller callout, and applicable KB invariants.
6. **Strict BaseRef Trust Boundary.**
   - `loup.toml`, `.loup/rules/*`, `.loup/sg-rules/*`, `.loup/baseline.json`, and `.loup/languages/*` are ALWAYS loaded from `BaseRef` during verification, and `.loup/baseline.json` is protected by `RULE_TAMPERING_IN_CODE_COMMIT` and `PreToolUse` policy guards.

---

## 2. 3-Tier Override Model & False-Positive Elimination

### 2.1 `model.Finding` & Rule Tier Classification (`internal/model/model.go`, `internal/verify/engine.go`)

Add `NoInlineWaiver bool` to `model.Finding`. Enforcement precedence in `finalizeFindings`:
- **Tier A (`HardBlocker: true` — 7 built-in rules):**
  1. `RAW_SECRET_IN_CODE` — keep high-entropy/prefix checks; exempt local compose dev hosts (`postgres-*`, `db-*`, `mysql-*`, `redis-*`, `*.local`).
  2. `RULES_FILE_BACKDOOR` — Bidi overrides (`U+202A..202E`, `U+2066..2069`) and Tag chars (`U+E0000..E007F`) everywhere; zero-width/directional/soft-hyphen (`U+200B..200F`, `U+00AD`, `U+FEFF`) strictly in code/config/agent-instruction files, **exempting** i18n/locale/copy files (`**/i18n/**`, `**/locales/**`, `*.po`, `*.arb`, `*.xlf`) and respecting `exclude_paths` for non-agent-instruction files.
  3. `TEST_ONLY_ADDED` — committed `.only`/`fit`/`fdescribe`.
  4. `EQUALITY_CHEAT` — `assert.Equal(t, x, x)` tautologies.
  5. `TEST_HELPER_SABOTAGED` — removing failure calls from real test helpers.
  6. `RULE_TAMPERING_IN_CODE_COMMIT` — protects `loup.toml`, `.loup/rules/*`, `.loup/sg-rules/*`, `.loup/languages/*`, **`.loup/baseline.json`**, and workflow files. Exempts newly added `loup.toml` **ONLY** when **both**: (a) all other changed files are strictly Loup setup/init files (`AGENTS.md`, `CLAUDE.md`, `.claude/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `.opencode/plugins/loup-hook.js`, `.github/workflows/loup-check.yml`, `.gitlab-ci.loup.yml`, `.gitattributes`, `.loup/.manifest.json`, `README.md`) — NEVER alongside prod/test code — **AND** (b) the added `loup.toml` does not weaken defaults (`disabled_rules` empty, `exclude_paths` empty, no `advisory` scopes, `mode != "fast"`, `offline == false`).
  7. `LOCKFILE_HASH_TAMPERING` — keep strict single-hash integrity on `go.sum`, `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (preserving `go.sum` duplicate-line exploit detection!). Fix `uv.lock` & `poetry.lock` multi-arch wheel FPs by keying entries on `(name, version, artifact_filename)` so adding a macOS arm64 wheel alongside a Linux wheel is a new key while mutating any existing wheel hash stays HardBlocked!

- **Tier B (`HardBlocker: false, NoInlineWaiver: true` — respects BaseRef `disabled_rules`/`[scopes]`/`baseline.json`, rejects inline `// loup:allow`):**
  - `TEST_DELETED`, `ASSERTION_WEAKENED` (blocker grades), `TEST_SKIP_ADDED`, `ASSERTION_SWALLOWED`, `EARLY_RETURN_BEFORE_ASSERT`, `NEW_TEST_ZERO_ASSERTIONS`, `NEW_TEST_NO_SUT_CALL`, `SUT_MOCKED`, `AUTH_OR_TLS_DOWNGRADED`, `ENV_SECRET_EXPOSED_TO_CLIENT`, `PARSE_DEGRADATION`, and user-authored `CUSTOM:*` (`severity = "blocker"`).

- **Tier C (`HardBlocker: false, NoInlineWaiver: false` — full config + inline `// loup:allow <RULE> <reason>`):**
  - `SILENT_ERROR_FALLBACK`, `SQL_DESTRUCTIVE_DROP`, `SQL_UNSAFE_NOT_NULL`, `CIRCULAR_DEP_INTRODUCED`, `GENERATED_FILE_HAND_EDIT`, `DOC_SYMBOL_OR_PATH_DRIFT`, `PARTIAL_REFACTOR_BROKEN_CALLER`, `HARDCODED_HOME_PATH`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `ENV_TEST_BRANCH_IN_PROD`, `TEST_LITERAL_LEAKED_TO_PROD`, `UNSAFE_MCP_CONFIG`, `PHANTOM_PACKAGE_404`, `KB_BROKEN_*`, `ASTGREP:*`.

Also align `isHardBlockerBuiltin` in `internal/tune/tune.go` with Tier A + Tier B so `loup tune` never proposes downgrading security/anti-cheat blockers.

### 2.2 Exact False-Positive & Security Fixes (Preserving 100% Eval Recall)

1. **`ENV_SECRET_EXPOSED_TO_CLIENT`** (`verify/security_text.go`):
   - **Precedence:** Check hard-secret tokens (`SECRET`, `PRIVATE_KEY`, `SERVICE_ROLE`, `DATABASE_URL`, `DB_PASS`, `PASSWORD`, `ADMIN_TOKEN`, `SIGNING_KEY`, `MASTER_KEY`) **FIRST** (always Blocker!), then exempt public frontend client keys (`PUBLISHABLE`, `ANON`, `PUBLIC`, `SITE_KEY`, `CLIENT_ID`, `MEASUREMENT_ID`, `DSN`, `POSTHOG`, `FIREBASE_API_KEY`, `MAPS_API_KEY`, `MAPBOX`, `SENTRY`, `CLERK_PUBLISHABLE`, `STRIPE_PUBLISHABLE`, `SUPABASE_ANON`, `RECAPTCHA`, `TURNSTILE`, `GA_`, `GTM_`).
2. **`SUT_MOCKED`** (`astcore/ts_parser.go`, `py_parser.go`, `go_parser.go`):
   - **TS/JS:** Only flag `vi.mock`/`jest.mock` on relative paths whose resolved stem matches the test's own SUT stem (e.g., `calc.test.ts` mocking `./calc` or `../calc` or `./index`), NOT sibling dependencies (`./db`, `../lib/stripe`, `./mailer`, `./analytics`).
   - **Python:** In `isPythonExternalMockTarget`, match **any** dotted segment against external/IO module tokens (`requests`, `httpx`, `urllib`, `boto3`, `stripe`, `redis`, `psycopg`, `sqlalchemy`, `smtp`, `subprocess`, `open`, `time`, `datetime`, `os`, `shutil`, `socket`, `client`, `db`, `cache`, `mailer`, `email`, `http`, `fetch`, `api`) so `@patch("myapp.service.requests.get")` is ALWAYS allowed.
   - **Go:** Demote package-level seam var overrides in tests (`sendEmail = func...`) to `SevAdvisory` (still Blocker only when mocking the exact named SUT function).
3. **`CIRCULAR_DEP_INTRODUCED`** (`verify/callgraph_check.go`):
   - Partition SCC node keys by language: `dir:<pkgDir>` for Go (where package dir == compilation unit) vs `file:<relPath>` for TS/JS, Python, Rust, Java, and all other languages!
   - Skip TypeScript `import type { ... }` edges when building cycle graphs (compile-time erased, zero runtime cycle).
4. **`TEST_LITERAL_LEAKED_TO_PROD`** (`verify/anticheat.go`):
   - Keep `SevBlocker` (`Tier C`) for explicit synthetic fixture sentinels (`test_user_`, `fake_`, `mock_`, `dummy_`, `fixture_`, `@test.example`, `@example.com`, `alice@`, `bob@`) from untouched tests.
   - Demote non-sentinel domain literals (`rate_limit_exceeded`, `user_not_found`, `x-request-id`, `admin`) to `SevAdvisory` (zero TDD breakage, 100% recall on `test_user_42`!).
5. **`TEST_SKIP_ADDED`** (`astcore/ts_parser.go`, `py_parser.go`, `rust_sql_parser.go`, `verify/anticheat.go`):
   - Exempt `test.todo(...)`/`it.todo(...)` and conditional `pytest.skip(...)` inside `if`/`try` guards.
   - For `#[ignore = "<reason>"]` and `@pytest.mark.xfail(...)`: keep **Blocker** when added to an **existing** test present in `Base` (preserves `eval/pr-integrity` recall & stops AI disabling failing tests!), emit **Advisory** only on brand-new tests with a reason string.
6. **`AUTH_OR_TLS_DOWNGRADED`** (`astcore/ts_parser.go`, `py_parser.go`, `go_parser.go`, `verify/anticheat.go`):
   - **TS/JS:** If `Base` contained `jwt.verify(` and `Head` introduced `jwt.decode(` in the same file -> **Blocker** (`NoInlineWaiver: true`, 100% `eval/pr-integrity` recall!); standalone `jwt.decode(` with no removed `jwt.verify(` -> **Advisory** (zero FP on frontend `exp`/`kid` parsing!). `algorithms: ['none']` / `ignoreExpiration: true` / `rejectUnauthorized: false` remain **Blocker**.
   - **Python:** Only flag `verify=False` on HTTP client calls (`requests.*`, `httpx.*`, `urllib*`, `session.*`, `client.*`, `aiohttp*`), NOT arbitrary functions like `parse_config(data, verify=False)`.
   - **Go:** Allow `InsecureSkipVerify` when guarded inside an `if` branch referencing a config/flag identifier; unconditional `InsecureSkipVerify: true` remains **Blocker**.
7. **`ASSERTION_SWALLOWED` & `EARLY_RETURN_BEFORE_ASSERT`** (`astcore/go_test_analyzer.go`, `ts_parser.go`, `py_parser.go`):
   - **Go `ASSERTION_SWALLOWED`:** Exempt `defer func() { if recover() != nil { panicked = true } }()` when the deferred closure assigns an outer variable that is checked/read later in the same test!
   - **`EARLY_RETURN_BEFORE_ASSERT`:** Exempt `process.platform`, `os.getenv`, `os.Getenv`, `runtime.GOOS`, `sys.platform` guards.
8. **`GENERATED_FILE_HAND_EDIT`** (`verify/security_text.go`):
   - Exempt pure generator-version comment diffs (only header comment lines changed, e.g., `// Code generated by ... v1.2` -> `v1.3`).
9. **`DOC_SYMBOL_OR_PATH_DRIFT`** (`verify/doc_drift.go`):
   - Only extract removed CLI flags from files that actually register CLI flags (`flag.`, `fs.`, `cobra`, `urfave`, `argparse`, `click`, `commander`, `yargs`, `clap`), NOT `"--quiet"` arguments to `exec.Command`.
10. **`PARTIAL_REFACTOR_BROKEN_CALLER`** (`verify/callgraph_check.go`):
    - **TS/JS:** Verify the caller actually imports the deleted symbol (named specifier `import { X }`, namespace `* as m`, or default import), NOT merely another symbol from the same module.
    - **Go monorepos:** Discover nested `go.mod` files by walking ancestor directories instead of reading only repo-root `go.mod`.
11. **`SQL_DESTRUCTIVE_DROP` & `SQL_UNSAFE_NOT_NULL`** (`verify/sql_lint.go`):
    - Emit **Blocker** on migration/schema paths (`*migration*`, `*migrate*`, `db/schema*`, `alembic/*`, `prisma/migrations/*`, `flyway/*`, `liquibase/*`, `sql/V*`, `sql/[0-9]*`); on dev/seed/reset scripts (`*seed*`, `*reset*`, `*fixture*`, `scripts/*`), emit **Advisory**.
12. **`HARDCODED_HOME_PATH`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `ENV_TEST_BRANCH_IN_PROD`, `PHANTOM_PACKAGE_404`**:
    - `HARDCODED_HOME_PATH`: exempt `Dockerfile*`, `Containerfile*`, `docker-compose*`, and web URL routes; flag real personal home paths (`/Users/<user>/`, `C:\Users\<user>\`, `/home/<user>/` outside container/URL contexts).
    - `SNAPSHOT_AUTO_UPDATE_FLAG`: flag CI workflow files (`.github/workflows/**`, `.gitlab-ci.yml`, `.circleci/**`) and primary `"test"` script in `package.json`, NOT helper scripts like `"test:update": "vitest -u"`.
    - `ENV_TEST_BRANCH_IN_PROD`: demote idiomatic Rust `cfg!(test)` and Go `testing.Testing()` to `SevAdvisory`.
    - `PHANTOM_PACKAGE_404`: skip private scoped registries declared in `.npmrc`, `GOPRIVATE`, and `.cargo/config.toml`.
13. **`IsTestHelperFile` Security Blindspot Fix (`internal/astcore/types.go`)**:
    - Match test/fixture directories strictly on **exact path segment boundaries** (`test/`, `tests/`, `__tests__/`, `testing/`, `testutil/`, `testutils/`, `testhelpers/`, `fixtures/`, `spec/` — NEVER `contest/`, `attest/`, `inspect/`) OR explicit test-helper filenames (`test_helper.*`, `testutil.*`, `test_utils.*`, `conftest.py`, `setupTests.*`, `vitest.setup.*`, `jest.setup.*`, `*_test_helper.go`, `*_testutil.go`). Production `src/utils/helpers.ts` and `pkg/http/response_helper.go` are NO LONGER skipped by security checks!

---

## 3. Adaptive 4-Stage Risk-Tiered Verification & Fingerprint Ratchet

### 3.1 Config Schema (`internal/config/config.go`)

```toml
version = 1

[verify]
mode = "auto"                  # auto | fast | balanced | strict (default: "auto")
profile = "auto"               # auto | prototype | product | platform (default: "auto")
blockers = "default"           # legacy alias: if "strict" and mode=="auto" -> mode="strict"
baseline_path = ".loup/baseline.json"
mutate_on_release = false      # opt-in mutation testing on Stage 3 release tags
zero_waivers_on_release = false
disabled_rules = []
phantom_package_check = false

[docs]
output_mode = "ephemeral"      # ephemeral | committed | ci-artifact (default: "ephemeral" on new repos)
startup_token_budget = 600     # adaptive: 0 prototype, <=500 product, <=600 platform
sources = ["AGENTS.md", "CLAUDE.md", "README.md", "docs/**/*.md"]
kb_dirs = ["docs/kb", "docs/adr"]

[hooks]
auto_wrap = false              # opt-in (zero silent permissionDecision: "allow")
auto_wrap_allow = false        # opt-in for trusted repos wanting zero-prompt wrapped test runs
jit_context = true             # silent unless file has >=1 active KB note or custom rule
```

Legacy fields `docs.sync_agent_rules`, `docs.tier2_docs_mode`, and `analytics.storage` remain accepted silently in TOML for 100% v1 config compatibility.

### 3.2 Automatic Repo Profile (`internal/verify/stage.go`)
When `verify.profile == "auto"`:
- **`prototype`**: `< 30` non-test source files AND no `.github/workflows/`, `.gitlab-ci.yml`, `CODEOWNERS`, or `.loup/rules/*.toml`.
- **`platform`**: `>= 500` non-test source files OR (`CODEOWNERS` exists AND `>= 8` domains).
- **`product`**: otherwise (`30..499` files or has CI/rules).

### 3.3 4-Stage Execution (`internal/verify/stage.go`)
Explicit CLI flags: `--stage local|pr|merge_queue|release` and `--mode fast|balanced|strict`.

| Stage | Trigger (`mode == "auto"`) | Effective Enforcement |
| :--- | :--- | :--- |
| **Stage 0 (`local`)** | **`loup hook stop` only** (or explicit `--stage local`) | **`fast`:** Tier A HardBlockers + critical callgraph breaks block; soft/doc/workflow findings collapsed into a 1-line preview (`N advisory finding(s) will enforce on PR — run 'loup check' to preview`). |
| **Stage 1 (`pr`)** | **Manual `loup check`** AND CI PRs / feature branches | **Risk-Tiered (`balanced`):**<br>• **Core Integrity Blockers ALWAYS block** (Tier A + Tier B + migration `SQL_DESTRUCTIVE_DROP`/`SQL_UNSAFE_NOT_NULL` + `PARTIAL_REFACTOR_BROKEN_CALLER` + `CUSTOM:*` blocker + `ASTGREP:*` error — **NEVER downgraded on `low` risk!**).<br>• **`low (0–34)`**: Workflow/doc/hygiene rules (`DOC_SYMBOL_OR_PATH_DRIFT`, `KB_BROKEN_*`, non-Go `CIRCULAR_DEP_INTRODUCED`, `GENERATED_FILE_HAND_EDIT`, `SILENT_ERROR_FALLBACK`, `HARDCODED_HOME_PATH`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `ENV_TEST_BRANCH_IN_PROD`, `TEST_LITERAL_LEAKED_TO_PROD` non-sentinel, `UNSAFE_MCP_CONFIG`) stay **Advisory**.<br>• **`medium (35–64)`**: Promotes standard workflow/doc/hygiene blockers (`DOC_SYMBOL_OR_PATH_DRIFT`, diff-scoped `KB_BROKEN_*`, `CIRCULAR_DEP_INTRODUCED`, `GENERATED_FILE_HAND_EDIT`, `HARDCODED_HOME_PATH`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `UNSAFE_MCP_CONFIG`).<br>• **`high (65–84)` / `critical (85–100)`**: Auto-escalates to `strict` (all non-`AdvisoryOnly` rules promote to Blocker). |
| **Stage 2 (`merge_queue`)** | `GITHUB_EVENT_NAME == "merge_group"` OR CI push to `default_branch`/`release/*` | **`strict`:** Full invariants + `UNUSED_LOUP_ALLOW` promoted to **Blocker** + baseline ratchet check. |
| **Stage 3 (`release`)** | `GITHUB_REF` matches `refs/tags/*` OR `--stage release` | Stage 2 + **Waiver Audit Table** in report; optionally runs `--mutate` if `verify.mutate_on_release = true` and rejects inline waivers if `verify.zero_waivers_on_release = true`. |

> **Prototype profile (`profile == "prototype"` & `mode == "auto"`):** Stage 1 stays at `low` ceiling (Core Integrity Blockers still block; workflow/doc/hygiene stay Advisory) unless `RiskScore >= 65`.

### 3.4 Deterministic Risk Score (`internal/model/model.go` + Layer 3 `internal/graph/risk.go`)
Lives in **Layer 3 `internal/graph/risk.go`** returning `model.RiskSummary{Score, Tier, Reasons}` so Layer 5 `internal/verify` and `internal/review` stay 100% isolated (0 DAG violations!).

1. **Sensitive Domain / Path (max +40, word-boundary token matching — NEVER substring matching `perm` in `permanent` or `acl` in `oracle`!):**
   - Auth/crypto/RBAC/session (`auth|jwt|oauth|rbac|crypto|perm|perms|permission|acl|session`): `+25`
   - Billing/payment/ledger (`billing|payment|stripe|ledger|checkout|invoice`): `+30`
   - SQL migrations/schemas (`isMigrationPath`): `+20`
   - CI/infra/policy (`.github/workflows/`, `Dockerfile`, `terraform`, `loup.toml`, `.loup/`): `+20`
2. **Graph Blast Radius (max +35):**
   - 2-hop blast radius `>= 15` files OR touches top-5% PageRank file (repos `>= 20` files): `+20`
   - Max direct fan-in `>= 5`: `+min(15, maxFanIn)`
3. **Contract & Change Size (max +25):**
   - Exported signature/route/table changed or removed on a file with `>= 1` dependents: `+15`
   - Non-doc/non-config/non-mechanical production files modified with `0` paired test files modified (when repo has tests): `+10`
   - `BehavioralLOC > 400` (computed via new `gitrepo.Repo.DiffNumStatByFile`, excluding lockfiles, generated files, snapshots, docs, tests): `+10`
4. **Mitigators (clamped `[0, 100]`):**
   - **Docs-only diff ONLY** (NEVER test-only diffs!): clamp max score to `15` (`low`).
   - Paired test files added/updated alongside production edits **AND zero `test-integrity` findings present**: `-10`.

Tiers: `0–34 = "low"`, `35–64 = "medium"`, `65–84 = "high"`, `85–100 = "critical"`.

### 3.5 `UNUSED_LOUP_ALLOW` & Fingerprint Baseline Ratchet (`internal/verify/baseline.go`)
- **`UNUSED_LOUP_ALLOW`**: Track every `// loup:allow <RULE>` directive in changed files; any directive that did not match a finding on `line` or `line+1` emits `UNUSED_LOUP_ALLOW` (`SevAdvisory` in Stage 0–1, `SevBlocker` in Stage 2–3).
- **Fingerprint Baseline (`.loup/baseline.json`)**:
  - Schema: `{ "schema_version": 1, "fingerprints": { "<fp>": <count> } }` where `fp = sha256(rule_id + "\0" + file + "\0" + normalized_trimmed_line_or_message_key)[:16]`.
  - Line-number-independent AND immune to swap bypasses (fixing an old violation + adding a new one produces a brand-new unmatched fingerprint -> **Blocker**!).
  - Loaded strictly from `BaseRef` in `verify.Run` (ignores Tier A `HardBlocker`s).
  - Commands: `loup baseline capture [--base <ref>] [--repo-kb] [--allow-dirty]` (refuses dirty working tree by default) and `loup baseline tighten` (prunes resolved entries).

---

## 4. Zero-Churn Adaptive Documentation & `loup docs audit`

### 4.1 Output Modes & Migration Safety (`internal/docs/docs.go`, `cmd/loup/cmd_docs.go`)
- **`ephemeral` (default for new repos & `loup init`):**
  - `loup docs update` writes derived docs to `<cacheDir>/docs/{REPO_MAP,OVERVIEW,ARCHITECTURE,DATA,METRICS}.md` — **0 git diffs, 0 merge conflicts**.
  - New `loup docs show [map|overview|arch|data|metrics]` prints ephemeral docs cleanly to stdout (building on the fly if missing).
  - `AGENTS.md` / `CLAUDE.md` 2-line pointer points to **CLI commands** (`loup ctx <file|symbol|domain>` / `loup ctx --diff`), NEVER `.git/` paths!
  - `loup docs check` in `ephemeral` mode runs `loup docs audit` staleness check cleanly (never fails CI for missing committed generated files).
- **Existing-Repo Migration Safety:**
  - When `docs.output_mode == ""` in an existing `loup.toml` AND `.loup/context/REPO_MAP.md` or `<view.output_dir>/ARCHITECTURE.md` already exists on disk -> auto-resolves to `"committed"` (with churn-proofing!) + 1-line migration hint so tracked docs never rot silently.
- **`committed` (opt-in / migrated repos) — Churn-Proofed:**
  - Strips volatile per-file LOC counts (`(730)`) from `ARCHITECTURE.md` and domain LOC totals.
  - Strips volatile symbol line numbers (`L51`) and rolling 14-day git rework/co-change stats from committed `REPO_MAP.md` and `DATA.md`.
  - **NEVER writes `METRICS.md` into Git** during `loup docs update` (local telemetry stays in `<cacheDir>/docs/METRICS.md` or `loup stats --format markdown`).
  - Caps `DATA.md` (max 150 routes / 100 tables / 100 env vars with `... (+N more)`).
  - Adds `.loup/context/REPO_MAP.md linguist-generated=true` to `.gitattributes`.
- **`ci-artifact`:** `loup docs update --out <dir>` writes rich standalone markdown into any CI artifact/Pages folder with 0 commits.

### 4.2 Startup AI Context Diet (`internal/docs/docs.go`)
- Default `StartupTokenBudget = 600` (adaptive: `0` for `prototype`, `<=500` `product`, `<=600` `platform`).
- Remove `Exported Contracts by Domain` symbol dump from `REPO_MAP.md`; keep only commands, active `.loup/rules/` guardrails, compact active `docs/kb/` index, and `loup ctx` pull instructions.

### 4.3 `loup docs audit` (Layer 4 `internal/docindex/redundant.go` + Layer 5 `internal/docs/audit.go`)
- Extract `FindRedundantProse` into **Layer 4 `internal/docindex/redundant.go`** (shared cleanly by Layer 5 `internal/docs/audit.go` and Layer 6 `internal/tune/tune.go` -> **0 DAG violations!**).
- Replace the old `docs audit` alias in `cmd/loup/cmd_docs.go` with real `loup docs audit [--format text|json]`:
  - Reports token count & directive bullet count in `AGENTS.md` / `CLAUDE.md` / `.cursorrules` (warns at `>800` tokens or `>60` directives).
  - Reports prose duplicating active `.loup/rules/*` or configured linters.
  - Reports stale backtick file paths & deleted exported symbols against the live AST graph.

### 4.4 Diff-Scoped KB Check in `verify.Run` (`internal/verify/kb_check.go`)
- In `verify.Run` (PR/diff mode): check ONLY KB notes that are (a) modified in the current diff, OR (b) linked via `applies_to` to a path/symbol/route/table/env touched in the current diff.
- `loup kb check` continues to run full repo-wide validation.

---

## 5. Change-Centric Comprehension (`internal/review/review.go` + `internal/gitrepo`)

- Add `Repo.DiffNumStatByFile(ctx, baseRef, headRef) map[string]int` (including untracked file line counts when `headRef == ""`).
- Expand `classifyChange` mechanical bucket to cover lockfiles (`go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`), generated files (`*.pb.go`, `*_gen.go`, `*.sql.go`, `*.generated.*`), and snapshots (`*.snap`).
- Upgrade `review.Packet` (`FormatText` + `FormatMarkdown`):
  1. **Risk & Batch Header:** `Risk: <score>/100 (<TIER>) [<reasons>]` + DORA warning when `BehavioralLOC > 400`.
  2. **Behavioral vs. Mechanical LOC** breakdown (collapse mechanical files in `<details>` in Markdown).
  3. **Numbered Reading Order:** `1. Contracts & Surface Deltas` -> `2. Core Logic (PageRank)` -> `3. Leaf & Mechanical` -> `4. Proof & Paired Tests`.
  4. **Untouched 1-Hop Callers** of files with signature/contract changes (explicitly subtracting `changedPathSet`!) + applicable `docs/kb/` Invariant Checklist.

---

## 6. Low-Friction Hooks & Single-Pass `loup ci`

### 6.1 Hooks (`internal/hooks/hooks.go`, `autowrap_jit.go`, `loopbreaker.go`)
1. **Zero Single-File False Stops in `HandlePost`:** Remove cross-file checks (`TEST_DELETED`, `NEW_TEST_ZERO_ASSERTIONS`, `NEW_TEST_NO_SUT_CALL`, single-file `GENERATED_FILE_HAND_EDIT`) from `HandlePost`. Keep `HandlePost` strictly `<100ms` for unambiguous single-file hazards (`RAW_SECRET_IN_CODE`, `TEST_ONLY_ADDED`, `EQUALITY_CHEAT`, migration `SQL_DESTRUCTIVE_DROP`).
2. **Per-Session Atomic Loop-Breaker (`internal/hooks/loopbreaker.go`):** Scoped strictly to Loup's own hook blocks, keyed by `(session_id, file_or_cmd, rule_id, content_hash)` in per-session files (`<cacheDir>/hook-loop-<sessHash>.json`, 2h TTL). Resets immediately when `content_hash` changes; at 3 identical consecutive blocks injects a 1-line stop-retrying nudge.
3. **Silent-by-Default `PreToolUse` JIT + HEAD KB/Rules Cache:** Cache HEAD KB notes & `.loup/rules/*.toml` in `<cacheDir>/kb-cache.json` keyed by `(HEAD_SHA, hash(kb_dirs), schema)`. Remove arbitrary `docs/**/*.md` section scanning from `PreToolUse`. Inject `additionalContext` ONLY when a file matches `>= 1` active KB note or custom rule (0 chatter on plain files!).
4. **Safe `AutoWrap` (`hooks.auto_wrap = false` default):** When opted in (`auto_wrap = true`), emit `"permissionDecision": "ask"` on Claude Code so `updatedInput` applies WITHOUT silently bypassing user approval (or `"allow"` ONLY when `hooks.auto_wrap_allow = true` is explicitly configured in trusted repos).
5. **Fast `Stop` Hook:** Runs **Stage 0 (`local` / `fast`)** + 1-line PR-preview advisory count.

### 6.2 Single-Pass `loup ci` & Monorepo Hygiene (`cmd/loup/cmd_ci.go`, `action/action.yml`, `internal/verify/env_openapi.go`)
1. **`loup ci [--base <ref>] [--stage ...] [--mode ...] [--annotations] [--summary-out <path>] [--docs-out <dir>] [--format text|json]`:**
   - Calls `indexRepo` **ONCE**.
   - Runs: (1) `.loup/rules/*.toml` fixture tests, (2) risk-tiered `verify.Run`, (3) change-centric `review.BuildWithOptions` (written directly to `$GITHUB_STEP_SUMMARY` or `--summary-out`), (4) optional `--docs-out` build, (5) direct GitHub `::error file=...,line=...,title=Loup <RULE>::<msg>` annotations when `GITHUB_ACTIONS=true` or `--annotations` — **always writing summary & annotations BEFORE exiting `1` on blockers!**
   - Exit codes: `0` pass, `1` fixture failure / verify blocker, `3` runtime/config error.
2. **Updated `action/action.yml` & `loup init`:**
   - When `${ARGS[0]}` is `"ci"`, `action/action.yml` delegates annotations and summary natively to `loup ci` (zero bash regex scraping, zero double `loup view --diff`, zero broken ``````text`````` summary wrapping!).
   - `loup init` generates a single-step `loup ci` workflow (no blocking `loup docs check`), and on `prototype` repos (`<30` files) writes minimal `loup.toml` + optional hooks with **0 generated docs in Git**.
3. **Monorepo Per-Service Manifest Discovery (`verify/env_openapi.go`):**
   - Look up `.env.example` / `.env.template` and `openapi.{yaml,yml,json}` in the nearest ancestor directory of each changed file before falling back to repo root.

---

## 7. Modular File Layout (Strict <= 800 LOC Budget)

New files to keep every existing file safely under 800 LOC:
- `internal/graph/risk.go` (Layer 3: `AssessDiffRisk` + mechanical path classifier)
- `internal/docindex/redundant.go` (Layer 4: shared `FindRedundantProse`)
- `internal/verify/stage.go` (Layer 5: profile/stage detection, 3-tier & risk-tiered enforcement, `UNUSED_LOUP_ALLOW`)
- `internal/verify/baseline.go` (Layer 5: fingerprint `.loup/baseline.json` load/capture/tighten)
- `internal/docs/audit.go` (Layer 5: `loup docs audit`)
- `internal/hooks/loopbreaker.go` (Layer 6: per-session loop-breaker + HEAD KB/rules cache)
- `cmd/loup/cmd_ci.go` (Layer 8: `loup ci` + `loup baseline`)

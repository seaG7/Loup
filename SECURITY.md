# Security Policy

## Loup's Security Architecture

Loup is designed from the ground up to operate safely in untrusted AI-assisted repositories and CI environments:

- **Zero Background Daemon / Zero External Telemetry:** Loup never phones home. All analytics stay locally inside `<git-common-dir>/loup/` (`runs.jsonl`, `hook-trace.tsv`), and local records plus `loup stats --export` automatically scrub home paths, Bearer tokens, URI credentials, CLI secret flags, and API key prefixes.
- **Strict Offline Kill-Switch:** Setting `LOUP_OFFLINE=1` or `offline = true` in `loup.toml` disables every optional network call (`loup digest --from-gh`, `phantom_package_check`) fail-closed.
- **BaseRef Trust Boundary:** During `loup check`, `loup hook`, and `loup test`, policy files (`loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, `.loup/languages/*.{toml,scm}`) and local test wrappers (`./gradlew`, `./mvnw`, `phpunit` and sibling wrapper configs) are verified strictly against `BaseRef` / `HEAD`, preventing an AI commit from weakening its verification gate or injecting untrusted wrapper code.
- **HardBlocker Non-Bypassability:** Critical integrity and security rules reject inline `// loup:allow` and `disabled_rules`, and cannot be bypassed via `exclude_paths`.
- **Kernel-Confined Source Reads:** Source snippets in `loup digest` / `loup wrap` use Go's `os.OpenRoot`, blocking symlink escapes and path traversal at the OS boundary.
- **Isolated Mutation Sandboxing:** `loup check --mutate` executes strictly inside an ephemeral detached `git worktree` and never mutates the user's working tree.

## Reporting a Vulnerability

If you discover a security vulnerability, anti-cheat bypass, or sandbox escape in Loup, please open a **GitHub Security Advisory** (private vulnerability report) on [seaG7/Loup](https://github.com/seaG7/Loup/security/advisories/new) instead of posting exploit details in a public issue.

Please include:
- A minimal reproduction case (or failing Go test).
- Affected command or package.
- Impact assessment (bypass, arbitrary file read, command execution, etc.).

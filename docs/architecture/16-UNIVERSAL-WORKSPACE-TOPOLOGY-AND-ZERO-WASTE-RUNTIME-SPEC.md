# Spec 16: Universal Workspace Topology, Zero-Waste Runtime & Namespace-Accurate Polyglot Graph

**Status:** Approved (Post Red-Team Review — all P0/P1/P2 findings incorporated)  
**Scope:** Establish a single 2027-grade architecture so `Loup` embeds cleanly and runs with **zero wasted work** across *any* repository layout — Unity/Godot/Unreal games (root or nested), polyglot monorepos, .NET/JVM/Go/Rust/TS/Python services, mobile (iOS/Android/Flutter), embedded C/C++, and repositories that already run other AI harness systems (Cursor Rules, Claude/Codex playbooks, custom agent frameworks) — while upholding **strict 8-layer Package DAG isolation**, **< 800 LOC per file**, **zero-write read-only commands**, **0 new top-level CLI verbs**, **$0 LLM**, and **security fail-closed invariants**.

---

## 0. Problem Statement & Empirical Baseline

Real-world validation against a ~100k-file nested Unity C# repository (`SampleGame/UnityProject/`, ~2,000 `.cs` files, dozens of `.asmdef` assemblies, tens of thousands of `.meta`/binary assets, existing `AGENTS.md` playbooks) surfaced six systemic gaps that affect both gamedev and large non-gamedev repositories:

| # | Symptom (Measured) | Root Cause | Universal Impact (Beyond Gamedev) |
|---|---|---|---|
| 1 | Warm commands take **6.5–11.5s** (`loup hook stop` times out at 150ms!) | `gitrepo.ListWorkingFiles` runs `git ls-files -d -o --exclude-standard -t -z` (**5,498ms** sequential `lstat` on Windows) instead of `git status --porcelain --untracked-files=all -z` (**222ms**, 25× faster) | Every large repo on Windows/macOS (monorepos, Android/iOS, Unreal, Rust `target/`, Node `node_modules/`) |
| 2 | Nested project misclassified as `archetype=prototype`, `detected stack: generic`, emits `$ dotnet test` & GitHub CI YAML | `config.DetectArchetype` only scans depth 0–1 (and depth-1 single subproject falls into `ArchetypeBackend` with `HasCLITestRunner: true`) | Nested `.sln`/`.csproj`, `src/backend`, `mobile/ios`, `game/MyGame/`, mono-branch repos |
| 3 | Entire 20-assembly game collapses into 1 graph node (`SampleGame/UnityProject`) | `graph.InferDomain` requires `parts[0] == "Assets"` and ignores Unity `.asmdef` assembly boundaries; `review.go` & `pr_hygiene.go` bypass `g.FileDomain` | Any repo where source lives under `<projectRoot>/...` or uses manifest-defined modules |
| 4 | 72% of indexed `.cs` files (1,560 / 2,130) are vendored plugins/packages (`Assets/Plugins/ThirdPartyLib`, `Packages/com.vendor.*`), inflating `ProfilePlatform`, `doctor` `oversized_files`, and `facts.cbor.zst` (3.75 MB) | No first-class `FirstParty` vs `Vendored` vs `Generated` vs `Asset` file taxonomy | C/C++ `third_party/`, iOS `Pods/`, Dart `*.g.dart`, Go `*.pb.go`, .NET `*.designer.cs` |
| 5 | 10/12 `DUPLICATE_HELPER_REUSE` findings are 100% false self-duplicates; `ActionHandler.cs` shows 76 callers (incl. audio module!) and `ActorBounds.cs` shows 193 callers / 229 false `Untouched Callers` | (a) C# `extractUniversalNodeName` grabs return type (`float3`/`ActorBounds`) instead of method name; (b) `symbol_edges.go` leaves `goDir == ""` for non-Go namespace langs & lacks namespace-imported type/static-call resolution; (c) `SymbolBlastRadius` only filters package fan-out for `.go`, not `.cs`/`.java`/`.kt`/`.scala`; (d) `IsTestFile` treats `.meta`/`.asmdef` under `/Tests/` as test files | Every .NET, Java, Kotlin, Scala, Swift codebase |
| 6 | Web-backend risk regex (`session` -> `auth/security +25`) promotes Unity netcode advisories to `BLOCKER`; `doctor` & `init --dry-run` write `.git/loup/facts.cbor.zst`; `init --local` installs 5 global agent hooks in a Codex-only repo; `docs audit` flags `Assets/...` in `AGENTS.md` as `stale_path` | Hardcoded web-SaaS defaults, missing `SkipSave: true` on read-only commands, eager global agent union, root-only path resolution in `docs audit` | Any non-SaaS repo (games, embedded, CLI, ML) and any repo with existing AI harness conventions |

---

## 1. Core Architectural Principle: Zero-Waste Runtime ("Never Do Unnecessary Work")

Efficiency is two-sided:
1. **Speed up necessary work** (fast git status I/O, bounded depth scanning, cached symbol/domain tables).
2. **Eliminate unnecessary work completely** (never parse vendored/generated/asset trees, never emit bogus test runners or CI files, never run SaaS auth heuristics on game sessions, never write cache files on read-only audits, never install hooks for agents unused in the repo, never flood callers with 64-file namespace fan-out).

All additions strictly preserve Loup's **8-Layer Package DAG**:
- **Layer 0 (`internal/model`):** bump `CacheSchemaVersion` (`10 -> 11`) for clean C# symbol/ref rebuild; add `FileRole` enum if shared across layers (or keep in Layer 1 `internal/config`).
- **Layer 1 (`internal/config`, `internal/gitrepo`):** `WorkspaceTopology` + `FileRole` taxonomy in `config`; fast `ListWorkingFiles` via `git status --porcelain` in `gitrepo`.
- **Layer 2 (`internal/astcore`):** C# accurate symbol name & type/call ref extraction; strict source-only `IsTestFile`.
- **Layer 3 (`internal/graph`):** Unity `.asmdef` & `PrimaryRoot`-aware domains; namespace-language 2-phase symbol resolution & fan-out filtering; archetype-aware `AssessDiffRisk`.
- **Layer 5 (`internal/docs`, `internal/review`, `internal/verify`):** `PrimaryRoot`-aware `AuditContextFiles`; `g.FileDomain` in `review` & `pr_hygiene`; `RoleVendored`/`RoleGenerated` guards in `DetectProfile` & `CheckCloneReuseHints`.
- **Layer 7 (`internal/setup`):** `WorkspaceTopology`-driven `RunDoctor`, `PlanAndApplyInit` (default branch + `NeedsCI`), `InstallSkill`.
- **Layer 8 (`cmd/loup`):** zero-write `SkipSave: true` on `doctor` and `init --dry-run`; repo-first hook agent selection; vendored-vs-explicit-include resolution in `indexRepoWithOpts`.

Zero circular imports, zero new dependencies, zero new top-level CLI commands.

---

## 2. Wave 16A — Fast Git I/O & Strictly Zero-Write Read-Only Commands

### 16A.1 Fast `ListWorkingSnapshot` & `ListWorkingFiles` (`internal/gitrepo/working_files.go`)
- **File Split (< 800 LOC guard):** `internal/gitrepo/gitrepo.go` is 758 LOC — place the new snapshot/porcelain implementation in `internal/gitrepo/working_files.go`.
- **Root Cause:** `git ls-files -d -o --exclude-standard -t -z` bypasses Git's multi-threaded index preload & fsmonitor on Windows, doing sequential `lstat()` across 100k+ files (**5.5s**). Furthermore, `indexRepoWithOpts` previously spawned **4 git subprocesses** (`ls-files --stage`, `ls-files -d -o`, `ls-files -s`, `status --porcelain`) parsing 100k stage lines twice!
- **Design:**
  - Introduce `WorkingSnapshot { Files []string; BlobOIDs map[string]string; DirtyMap map[string]bool; DirtyErr error }` and `Repo.ListWorkingSnapshot(ctx)`.
  - Run **only 2 parallel git commands**:
    1. `git -c core.quotepath=false ls-files --stage -z` → simultaneously populates BOTH tracked working files AND `BlobOIDs` (skipping `160000 ` submodules and `120000 ` symlinks!).
    2. `git --no-optional-locks -c core.quotepath=false -c status.renames=false status --porcelain=v1 --untracked-files=all --ignore-submodules=dirty -z` → populates deleted/typechanged/untracked files AND `DirtyMap` in ~220ms (**25× faster**!).
  - **Porcelain v1 `-z` edge-case precision (Red-Team P0-4):**
    - Format is `XY <path>\0` (and for `R`/`C` in `X`/`Y`, consumes the immediately following `<origPath>\0` — marking both paths dirty!).
    - `X == '?' && Y == '?'` → untracked non-ignored file (`others`, verified non-symlink/non-dir via `os.Lstat`).
    - Merge conflicts (`DU`, `UD`, `UU`, `AA`, `AU`, `UA`, `DD`) & typechanges (`T`): never blindly drop `DU`/`UD` (which exist on disk!). For any `X == 'D' || Y == 'D' || X == 'U' || Y == 'U' || X == 'T' || Y == 'T'`, verify actual working-tree state via `os.Lstat`: mark deleted only if missing, symlink, or directory!
    - All non-`??` entries mark `dirtyMap[p] = true`.
  - **Fail-closed fallback:** if `git status --porcelain` fails, fall back to `ls-files -d -o --exclude-standard -t -z` AND return `DirtyErr != nil` so `indexRepoWithOpts` sets `canUseBlobOID = false` (never trusting an empty `DirtyMap`!).
  - `ListWorkingFiles(ctx)` delegates cleanly to `ListWorkingSnapshot(ctx)`.

### 16A.2 True Zero-Write Read-Only Commands (`cmd/loup/cmd_ops.go`, `cmd/loup/cmd_init.go`, `internal/hooks/design_jit.go`)
- `cmdDoctor`: call `indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipSave: true})` so `loup doctor` writes **0 bytes** to `.git/loup/`.
- `cmdInit` when `*dryRun == true`:
  - Call `indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipSave: true})`.
  - **Red-Team P0-5 fix:** pass `dryRun` into `printDay1Diagnostic` (and skip `design.SaveCachedProfile` when `dryRun == true` via read-only discovery) so `loup init --dry-run` writes **0 bytes** — never creating `.git/loup/design-profile-*.json`!

---

## 3. Wave 16B — Unified `WorkspaceTopology` & File Role Taxonomy

### 16B.1 `WorkspaceTopology` Discovery (`internal/config/workspace.go`, Layer 1)
Replaces fragile depth-0/1 root heuristics with a single bounded (`maxDepth = 3`, `< 5ms`, skipping `IsEngineCacheDirName` and dot-dirs) topological scanner `DiscoverWorkspace(repoRoot string) WorkspaceTopology`:

```go
type DomainStrategy string

const (
    DomainPathBased DomainStrategy = "path"
    DomainUnityAsm  DomainStrategy = "unity-asmdef"
    DomainUnrealMod DomainStrategy = "unreal-module"
)

type WorkspaceUnit struct {
    Root             string         // "" for repo root, or POSIX relative path e.g. "SampleGame/UnityProject"
    Kind             Archetype      // unity | godot | unreal | web-frontend | mobile | embedded | cli-bot | backend
    Stacks           []string       // e.g. ["unity/csharp"], ["go", "golangci-lint"], ["node/ts", "biome"]
    HasCLITestRunner bool
    NeedsLockfile    bool
    NeedsCI          bool
    DomainStrategy   DomainStrategy
    ExcludeGlobs     []string       // Engine cache/build globs prefixed with Root
    VendoredGlobs    []string       // Third-party/vendored source globs prefixed with Root
    LockfileHints    []string       // Expected lockfile paths prefixed with Root
}

type WorkspaceTopology struct {
    Kind                  Archetype       // Overall repo archetype
    PrimaryRoot           string          // Non-empty when 1 nested unit governs the repo (e.g. "SampleGame/UnityProject")
    Units                 []WorkspaceUnit // Sorted deterministically by Root
    HasCLITestRunner      bool
    NeedsLockfile         bool
    NeedsCI               bool
    DefaultExcludeGlobs   []string        // Union of all units' cache/build excludes
    DefaultVendoredGlobs  []string        // Union of all units' vendored code globs
}
```

**Deterministic Classification Rules:**
1. Scan `repoRoot` at depth `0..3` (BFS, **never following symlinks** via `e.Type()&os.ModeSymlink == 0`, hard-capped at `maxDirs = 512` and `maxEntriesPerDir = 2048` per Red-Team P1-4, pruning `IsEngineCacheDirName(name)`, hidden dirs `.*`, and never descending inside an already-detected Unity/Godot/Unreal unit's `Assets/`, `Packages/`, `Content/`, `Source/`!).
2. Detect unit markers at any directory `dir` (relative POSIX `rel`):
   - **Unity:** `ProjectSettings/ProjectVersion.txt` OR (`Assets/` dir + `Packages/manifest.json`).
     - `HasCLITestRunner: false`, `NeedsLockfile: true` (`Packages/packages-lock.json`), `NeedsCI: false`, `DomainStrategy: DomainUnityAsm`.
     - `ExcludeGlobs` (prefixed with `rel`): `Library/**`, `Temp/**`, `Obj/**`, `obj/**`, `Logs/**`, `UserSettings/**`, `Builds/**`, `Build/**`, `BurstCache/**`, `AddressableAssetsData/**`, `SceneDependencyCache/**`, `MemoryCaptures/**`, `Recordings/**`, `Assets/TextMesh Pro/**`.
     - `VendoredGlobs` (prefixed with `rel`): `Assets/Plugins/**`, `Packages/**`.
   - **Godot:** `project.godot`.
     - `HasCLITestRunner: false`, `NeedsLockfile: false`, `NeedsCI: false`.
     - `ExcludeGlobs`: `.godot/**`, `.import/**`. `VendoredGlobs`: `addons/**`.
   - **Unreal:** `*.uproject`.
     - `HasCLITestRunner: false`, `NeedsLockfile: false`, `NeedsCI: false`, `DomainStrategy: DomainUnrealMod`.
     - `ExcludeGlobs`: `Intermediate/**`, `Saved/**`, `DerivedDataCache/**`, `Binaries/**`. `VendoredGlobs`: `Plugins/**`.
   - **Mobile:** `pubspec.yaml` (with `sdk: flutter`), `*.xcodeproj`/`*.xcworkspace`, or `build.gradle*` containing `com.android.application`.
     - `VendoredGlobs`: `Pods/**`, `Carthage/**`.
   - **Embedded:** `platformio.ini`, `sdkconfig`, `west.yml`, `prj.conf` (Zephyr).
     - `NeedsLockfile: false`, `NeedsCI: false` (unless CI exists), `HasCLITestRunner: false` (unless host tests exist).
   - **Web Frontend:** `next.config.*`, `vite.config.*`, `nuxt.config.*`, `svelte.config.*`, `astro.config.*`, `angular.json`.
   - **Standard Stacks (Backend / CLI / Lib):** `go.mod`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`, `package.json`, `pom.xml`, `build.gradle*`, `composer.json`, `Gemfile`, `mix.exs`, `Package.swift`, `build.zig`, `CMakeLists.txt`, `meson.build`, `*.sln`, `*.csproj`, `*.fsproj`.
   - **Important Unity Anti-Collision Rule:** Never create a separate `.NET` unit for `*.sln` / `*.csproj` located inside a detected Unity unit root (Unity auto-generates `.csproj`/`.sln` for IDE completion!).
3. **Overall Repo Synthesis:**
   - Workspace root markers (`pnpm-workspace.yaml`, `turbo.json`, `nx.json`, `lerna.json`, `go.work`, `Cargo.toml#[workspace]`, `settings.gradle*`, `package.json#workspaces`) OR `>= 2` independent units at distinct roots → `ArchetypeMonorepo` (`PrimaryRoot: ""`, `HasCLITestRunner: any(unit.HasCLITestRunner)`, `NeedsCI: true`, `NeedsLockfile: any(unit.NeedsLockfile)`).
   - Exactly **1 unit** (whether at depth 0, 1, 2, or 3!) → Repo inherits that unit's `Kind`, `HasCLITestRunner`, `NeedsLockfile`, `NeedsCI`, and sets `PrimaryRoot = unit.Root`!
   - **0 units** → `ArchetypePrototype` (`HasCLITestRunner: true`, `NeedsLockfile: false`, `NeedsCI: false`).
4. **Backward Compatibility:** `DetectArchetype(repoRoot)` becomes a thin wrapper over `DiscoverWorkspace(repoRoot)`, keeping all existing callers and unit tests green while adding `ProjectRoot` (`PrimaryRoot`) and `DefaultVendoredGlobs` to `ArchetypeInfo`!

### 16B.2 First-Party vs Vendored vs Generated vs Asset Taxonomy (`internal/config/file_role.go`, Layer 1)
```go
type FileRole uint8

const (
    RoleFirstParty FileRole = iota
    RoleVendored            // third_party/, vendor/, Assets/Plugins/, Packages/com.*, Pods/, external/, deps/
    RoleGenerated           // *.pb.go, *.generated.cs, *.designer.cs, *.g.dart, *.freezed.dart, *_gen.go, *.min.js
    RoleAsset               // .meta, .prefab, .unity, .asset, .vox, .fbx, .png, .csproj, .sln, lockfiles
)
```

**Explicit Override Precedence in `indexRepoWithOpts` (`cmd/loup/main.go`) (Red-Team P0-2 fix):**
1. Engine/build cache excludes (`DefaultExcludeGlobs`) + explicit `cfg.Git.ExcludePaths` → evaluated via `rules.MatchAnyGlob` (which supports `!pattern` negation globs!).
2. **Vendored opt-in WITHOUT breaking `include_paths` allowlist:**
   - Default vendored globs (`DefaultVendoredGlobs`) are combined BEFORE explicit `cfg.Git.ExcludePaths` in one `rules.MatchAnyGlob` slice (`append(DefaultVendoredGlobs, cfg.Git.ExcludePaths...)`)!
   - Thus a Unity studio opting in their own local package adds `exclude_paths = ["!Packages/com.mystudio.core/**"]` (or `"!SampleGame/UnityProject/Packages/com.mystudio.core/**"`) — keeping all of `Assets/**` indexed and verified!
   - **Case-sensitivity guard:** `Packages/**` is ONLY in Unity units' `DefaultVendoredGlobs` (NEVER matched globally by lowercase `packages/` in `ClassifyFileRole`, preserving JS/TS/pnpm/Turborepo `packages/*` monorepos!).
   - Universal `ClassifyFileRole(rel) == RoleVendored` checks strictly safe universal third-party segments: `vendor/`, `third_party/`, `third-party/`, `external/`, `extern/`, `Pods/`, `Carthage/` (and is ALSO overridable via `!pattern` in `cfg.Git.ExcludePaths`!).
3. Explicit `cfg.Git.IncludePaths` (when non-empty) remains a strict allowlist as documented.
4. Security invariant preserved: `verify.Run` STILL runs `RULES_FILE_BACKDOOR`, `CheckSecretsOnly`, and `CheckLockfileIntegrity` on modified excluded files (`verify/engine.go:160-182`).
5. `RoleGenerated`:
   - Excluded from `doctor` `oversized_files`, `DetectProfile` `srcCount`, `CheckCloneReuseHints`, `CodeHealth` regressions, and `BehavioralLOC` (unified with `IsMechanicalPath`).
   - Still verified by `GENERATED_FILE_HAND_EDIT` and security checks.

---

## 4. Wave 16C — Manifest-Driven Domains (Unity `.asmdef` + `PrimaryRoot`) & High-Precision C#/Namespace Graph

### 16C.1 `PrimaryRoot` & Unity `.asmdef` Domain Resolution (`internal/graph/domains.go`, `internal/graph/asmdef.go`)
- Add `discoverUnityAsmdefs(repoRoot, unityRoot string) []asmdefEntry`:
  - Scans `<unityRoot>/Assets` for `*.asmdef` files (skipping `Plugins`, `TextMesh Pro`, caches; depth <= 8; `< 5ms` for 71 files).
  - Parses JSON `{"name": "...", "rootNamespace": "...", "references": [...]}` (only ~40 lines of stdlib `encoding/json`!).
  - Stores `(dir, name, rootNamespace, references)` sorted longest `dir` first (nearest enclosing `.asmdef` wins — exact Unity compiler semantics!).
- In `graph.Build(repoRoot, files)`:
  - Compute `topo := config.DiscoverWorkspace(repoRoot)`.
  - For each file:
    1. If inside a Unity unit and matched by an `.asmdef`, assign `Domain = asmdef.Name` (e.g., `SampleGame.Core`, `SampleGame.Match`, `AppUI`, `SampleGame.World`, `SampleGame.Audio`).
    2. Otherwise strip matching `Unit.Root + "/"` prefix (if any) before running `InferDomain(strippedPath)`!
    3. For Unity paths without `.asmdef`: handle nested `Assets/.../Features/<Feature>/...` (or `Assets/Features/<Feature>/...`) cleanly → `Assets/<Feature>`, and `Assets/(Scripts|_Project|Code|Game|Runtime|Editor)/<Domain>/...` → `Assets/<Domain>`.
  - Only run `computeAdaptiveDomains` on path-derived domains (do NOT split explicit `.asmdef` domains unless >80 prod files, preserving clean assembly boundaries!).
- **Wire `g.FileDomain(path)` & overlay domain resolution everywhere (Red-Team P1-5):**
  - Store `domainFn func(string) string` on `Graph` so `g.FileDomain(path)` AND `OverlayWithDeletes` (`internal/graph/resolver_overlay.go:88`) assign identical `.asmdef` / `PrimaryRoot` domains to newly added PR files!
  - `internal/review/review.go:183, 295` → `g.FileDomain(ch.Path)`
  - `internal/verify/pr_hygiene.go:77` → `evalGraph.FileDomain(p.Path)`
  - `internal/verify/stage.go` (`DetectProfile` / `DetectProfileAtRef`) → filter `RoleVendored`/`RoleGenerated` before counting `srcCount` and strip `PrimaryRoot` when counting domains!
- **Zero-Waste `newDepResolver` Language Gating (`internal/graph/resolver.go`):**
  - Track which languages exist in `files` during `newDepResolver`'s indexing pass, and ONLY run `discoverGoModules` (if Go present), `discoverJSWorkspaces` + `readTSConfigPaths` (if JS/TS present), `discoverRustCrates` (if Rust present), `discoverPHPPSR4` (if PHP present), `discoverPythonSourceRoots` (if Python present)! Eliminates 2 redundant depth-6 `os.ReadDir` walks over Unity `Assets/` on every command!

### 16C.2 C# AST Precision Fixes (`internal/astcore/universal_csharp.go`, `internal/astcore/universal_parser.go`, `internal/astcore/types.go`)
- **File Split (< 800 LOC guard):** `internal/astcore/universal_parser.go` is 707 LOC — place all C#-specific tags query, node-name, namespace, and type-ref helpers in `internal/astcore/universal_csharp.go`.
1. **Fix Stage-1 `gotreesitter` C# Tags Query (Red-Team P0-1!) + `extractUniversalNodeName`:**
   - `gotreesitter@v0.59.0`'s built-in `inferredTagsQueryOverrides["c_sharp"]` uses `(method_declaration (identifier) @name) @definition.method` WITHOUT `name:`, emitting BOTH the return type (`float3`/`int2`/`ActorBounds`) AND the method name as duplicate `@definition.method` tags on the same line!
   - Override `tagsQ` for `c_sharp` in Stage 1 (`universal_csharp.go`) with explicit `name: (identifier) @name` on `method_declaration`, `class_declaration`, `struct_declaration`, `record_declaration`, `interface_declaration`, `enum_declaration`, `constructor_declaration`!
   - Keep `extractUniversalNodeName` C#-aware as defense-in-depth (selecting the identifier immediately preceding `parameter_list`/`type_parameter_list` when `ChildByFieldName("name")` is nil).
2. **Extract C# `FileFacts.Package` (`namespace`) & Rich `SymbolRef`s (Red-Team P1-1 & P2-4):**
   - Extract `namespace_declaration` and `file_scoped_namespace_declaration` name into `facts.Package` so `depResolver` resolves `using Foo.Bar;` via `byNamespace` even when C# folder paths don't match namespaces OR namespaces exceed 64 files!
   - During the single AST walk for `c_sharp`, extract high-signal type/base references (`Kind: "type"` / `"implements"`):
     - `generic_name` → type name + `type_argument_list` identifiers (`ComponentType.ReadOnly<ActorTag>()`, `RefRO<ActorBounds>`, `NativeList<QueuedItem>`).
     - `object_creation_expression` `type` field (`identifier` | `generic_name` | `qualified_name`).
     - `base_list` children (`identifier` | `generic_name` | `qualified_name`) → `Kind: "implements"`.
     - Static/type PascalCase qualifier from `invocation_expression` / `member_access_expression` (`ActorBounds.FromRadius(...)` → emits call ref + type ref `ActorBounds`).
     - Parameter & field type identifiers (PascalCase custom types, skipping C#/Unity primitives `float2`, `float3`, `float4`, `int2`, `int3`, `quaternion`, `string`, `object`, etc.).
   - Bump `model.CacheSchemaVersion = 11` so existing C# caches rebuild cleanly.
3. **Fix `IsTestFile` without breaking JSON/YAML test fixtures (Red-Team P1-6!):**
   - Reject engine/doc/binary non-code extensions at the top of `IsTestFile`: `.meta`, `.asmdef`, `.asmref`, `.asset`, `.prefab`, `.unity`, `.mat`, `.anim`, `.controller`, `.csproj`, `.sln`, `.md`, `.txt`, `.png`, `.jpg`, `.vox`, `.fbx`, `.ogg`, `.wav`.
   - Keep `.json`/`.yaml`/`.yml`/`.toml`/`.xml` behavior unchanged in `IsTestFile` (and filter non-code extensions in `FindPairedTests` / `InferTestCommandSpecs`) so `tests/fixtures/*.json` remains mechanical/test-fixture in `risk.go` and `secrets.go`!

### 16C.3 Namespace-Accurate 2-Phase Graph Resolution (`internal/graph/symbol_edges.go`, `internal/graph/symbol_blast.go`, `internal/graph/resolver.go`, `internal/graph/tests_pair.go`, `internal/graph/risk.go`, `internal/review/review.go`)
- **File Split (< 800 LOC guard):** `internal/graph/symbol_edges.go` is 711 LOC — move query/blast helpers (`CallersOfSymbol`, `SymbolBlastRadius`, `SymbolTestDependents`, `TraceSymbolFlow`, `isNamespaceDirImportFile`) into `internal/graph/symbol_blast.go`.
1. **Index `byNamespace` in `depResolver` (`internal/graph/resolver.go`, `resolver_polyglot.go`) (Red-Team P1-1):**
   - Index `FileFacts.Package` (normalized lowercase dot-path, e.g. `samplegame.core`, `samplegame.match`) into `byNamespace[langSuffixKey{family, ns}]` (uncapped or cap 256!) so `using SampleGame.Core;` resolves by actual declared C# namespace FIRST, falling back to `byDirSuf` when `Package` is absent!
2. **Fix `goDir` bug (`symbol_edges.go:258`):**
   - Change `if f.Lang == astcore.LangGo { goDir = path.Dir(f.Path) }` to `if isSameDirNamespaceLang(f.Lang) { nsDir = path.Dir(f.Path) }` so same-directory C#/Java/Kotlin/Swift symbols resolve at Priority 3!
3. **Add Priority 2b — Namespace-Imported File Resolution (`symbol_edges.go`):**
   - For namespace-import languages (`c_sharp`, `java`, `kotlin`, `scala`, `swift`), resolve `ref.Qualifier + "." + ref.Name`, `ref.Qualifier`, and unqualified `ref.Name` against `importedFiles`!
4. **Separate `symTestFileIn` for `FindPairedTests` (Red-Team P0-3!):**
   - Keep `symFileIn` strictly prod-only (preserving `FileCentrality`, `AssessDiffRisk`, `UntouchedCallers`).
   - Populate `symTestFileIn map[uint32][]uint32` in `buildSymbolEdges` when `tgt.file != f.Path && astcore.IsTestFile(f.Path)` and expose `g.SymbolTestDependents(file string) []string`!
   - In `FindPairedTests` (`tests_pair.go`): for namespace-import files (`.go`, `.cs`, `.java`, `.kt`, `.scala`), query `g.SymbolTestDependents(tp)` (plus `SymbolBlastRadius` prod dependents' tests) so tests in separate folders like `Assets/Tests/Editor/Core/MotionRoutingTests.cs` ALWAYS match accurately without dragging unrelated namespace tests!
5. **Eliminate Multi-File Namespace Fan-Out Without Dropping 1-to-1 Importers (Red-Team P1-2 & P1-3!):**
   - Track `multiFileImportEdge` (or `namespaceFanoutTargets` — files that received incoming `EdgeImports` from multi-file namespace resolution `len(targets) > 1` in `graph.Build`).
   - In `SymbolBlastRadius(changedFiles, maxHops)` (`symbol_blast.go`):
     - For `isNamespaceDirImportFile(curFile)`:
       - Use `symIn` whenever `len(symIn) > 0`.
       - When `len(symIn) == 0`: if incoming edges are multi-file namespace fan-out (`g.isNamespaceFanout[cur.id]`) AND `curFile` exports symbols, do NOT dump 76–193 unrelated namespace importers as false callers! Keep `EdgeImports` fallback for 1-to-1 imports (like Java `import com.acme.OrderService;`) and 0-export files!
   - In `DomainEdges()` (`graph.go`): keep Go/TS/Python/Rust exact; ONLY for namespace-fanout languages (`c_sharp`, `java`, `kotlin`, `scala`) where `g.symFileOut[e.From]` exists, prefer `symFileOut` for cross-domain edges so `loup view` shows clean, genuine Unity `.asmdef` assembly dependencies!
   - In `AssessDiffRisk` (`risk.go:194,223`) and `review.go:397`: use `g.SymbolBlastRadius([]string{f}, 1)` so C#/Java/Go fan-in and contract caller counts reflect real symbol callers!

---

## 5. Wave 16D — Archetype-Aware Risk & Zero-Waste Init / Doctor / Docs Audit / Hooks

### 16D.1 Archetype-Aware Risk Calibration (`internal/graph/risk.go`, `internal/verify/engine.go`)
- Add `Archetype config.Archetype` to `graph.RiskInput` (populated in `verify.Run` from `config.DetectArchetype(repo.TopLevel)`).
- Define archetype-scoped sensitive domain matchers:
  - **Default (Web/Backend/Monorepo/CLI/Mobile):** existing `riskAuthRe` (`auth|jwt|oauth|...|session|...`), `riskBillingRe`, `IsMigrationPath`, `riskInfraRe`.
  - **Gamedev (`unity`, `godot`, `unreal`):**
    - `riskGameAuthRe`: same auth/crypto/security/token/acl/anticheat/authority markers, **excluding** generic game `session`/`sessions` (which matches `Match/Session` match orchestration in Unity!).
    - Keep `billing`/`payment`/`iap`/`store`, `crypto`/`security`/`anticheat`, and `infra`.
    - Do not add `+10 no paired tests updated` penalty when `!arch.HasCLITestRunner` and no automated CLI test gate exists (avoids inflating every gameplay/presentation tweak to `HIGH` risk and accidentally promoting `Advisory` findings to `BLOCKER`!).
- **Respect explicit comment rationale on empty `catch`? Wait — check invariant!**
  - In `SampleGame/AGENTS.md`: "не оборачивать падающий код в пустой catch".
  - `SILENT_ERROR_FALLBACK` is ALREADY `Severity: SevAdvisory` by default — it ONLY became `BLOCKER` on `AudioTransport.cs:304` because `risk=HIGH(80/100)` triggered `promoteStrict = true` due to the bogus `session` (+25) + 193-caller fan-out (+35) + no-tests (+10)!
  - Once risk is calibrated honestly, `AudioTransport.cs:304` surfaces cleanly as `[ADVISORY]` (zero cry-wolf blocking, still visible to the developer/agent!), and we do NOT weaken `SILENT_ERROR_FALLBACK` detection at all!

### 16D.2 Zero-Waste `loup init`, `loup doctor`, `loup docs audit`, `loup test`
1. **Repo-First Agent Hook Selection (`cmd/loup/cmd_init.go`):**
   - In `loup init --local` / `loup init --team` with `--hooks auto`:
     - Call `repoAgents := setup.DetectAgentDirs(repo.TopLevel)`.
     - If `len(repoAgents) > 0`, install hooks ONLY for `repoAgents` (zero clutter from unrelated globally installed CLIs!).
     - If `len(repoAgents) == 0` (fresh repo with no agent dirs yet), fall back to `setup.DetectGlobalAgents()`.
     - Explicit `--hooks all` continues to install all 8 harnesses.
2. **Smart CI Generation (`internal/setup/init.go`):**
   - In `PlanAndApplyInit`: when `opts.CI == "auto"`, check `topo := config.DiscoverWorkspace(repoRoot)`.
     - If `.github/workflows` or `.gitlab-ci.yml` already exists → `"github"` / `"gitlab"`.
     - Else if `!topo.NeedsCI` (Unity, Godot, Unreal, Embedded, Prototype) → `"none"` (never spam a Unity game repo with a broken Linux `ubuntu-latest` CI workflow unless the user explicitly runs `--ci github`!).
     - Else detect from git remote (`github.com` / `gitlab`).
   - When generating `.github/workflows/loup-check.yml`, accept optional `defaultBranch string`: if the repo's default branch is non-standard (e.g., `Development`, `trunk`), include it in `branches: [Development]` instead of hardcoding `[main, master]`.
3. **Nested-Root-Aware `loup docs audit` (`internal/docs/audit.go`):**
   - Discover `topo := config.DiscoverWorkspace(repoRoot)`.
   - When checking a backtick path reference `refPath` in `AGENTS.md` / `CLAUDE.md`, consider it valid if it exists under `repoRoot` OR under `filepath.Join(repoRoot, topo.PrimaryRoot)` (or any `unit.Root` in `topo.Units`) OR in `liveFiles`.
   - Eliminates dozens of false `stale_path` alarms in nested Unity and monorepo projects!
4. **Unit-Aware `loup test` & `loup review` (`internal/graph/tests_pair.go`, `cmd/loup/cmd_test_runner.go`):**
   - In `InferTestCommandSpecs(repoRoot, testFiles)`: for every `.cs` test file, check whether it resides inside a `WorkspaceUnit` with `Kind == ArchetypeUnity` (works for BOTH standalone nested Unity repos AND mixed monorepos containing `backend/` `.NET` + `client/` Unity!).
   - Skip `dotnet test` ONLY for `.cs` tests inside Unity units while STILL running `dotnet test` for real `.NET` backend units in the same monorepo!
   - Also propagate `topo.Units` into `detectWorkspaceStack` and `RunDoctor` lockfile check so nested `Packages/packages-lock.json` is found cleanly!

---

## 6. Verification & Acceptance Criteria

1. **Unit & Regression Tests (`go test ./...`):**
   - Nested Unity/Godot/Unreal/Monorepo/Embedded/Mobile `DiscoverWorkspace` tests (depths 0, 1, 2, 3 + mixed `.NET` backend + nested Unity monorepo!).
   - `ListWorkingFiles` porcelain `-z` tests (added, modified, deleted, renamed with spaces & non-ASCII, untracked, symlinks, submodules).
   - C# `method_declaration` return-type regression test (`float3`, `int2`, custom structs, generics — 0 duplicate symbols, 0 false `DUPLICATE_HELPER_REUSE`).
   - C# `using Namespace;` symbol-filtered blast radius test (unrelated sibling file in same namespace NOT reported as caller; real caller using `ActorBounds.FromRadius` or `RefRO<ActorBounds>` IS reported!).
   - `IsTestFile` rejects `.meta`, `.asmdef`, `.asset`, `.prefab`, `.unity` under `/Tests/`.
   - Unity `.asmdef` domain mapping test + `PrimaryRoot`-aware `AuditContextFiles` test.
   - `loup doctor` & `loup init --dry-run` zero-write test (asserts `.git/loup` does not exist after run!).
   - Repo-first `--hooks auto` test & `NeedsCI == false` init test.
2. **Dogfooding (`Loup` on `Loup`):**
   - `loup check` passes with 0 blockers, 8-layer DAG intact, every modified/created file `< 800 LOC`.
3. **Empirical Re-Benchmark on `a large nested Unity repository` (read-only, zero residue):**
   - `archetype=unity`, `detected stack: unity/csharp`, `HasCLITestRunner=false`.
   - Warm command latency drops from **6.5–7.2s → < 1.2s** (>5× faster!).
   - Indexed first-party files drop from **2,175 → ~635** (0 vendored third-party plugin/package noise in `doctor` or `facts.cbor.zst`).
   - `loup view` renders real `.asmdef` assembly graph (`SampleGame.Core`, `SampleGame.Match`, `AppUI`, `SampleGame.World`, `SampleGame.Audio`) instead of 1 node!
   - `loup test --dry-run` and `loup review` emit **0** `$ dotnet test` commands and **0** `.meta`/`.asmdef` in `[Affected Tests]`.
   - `loup review HEAD~1..HEAD` eliminates all 10 false C# return-type `DUPLICATE_HELPER_REUSE` advisories and false 229-caller fan-out.
   - `loup ctx --impact ActionHandler.cs` and `ActorBounds.cs` show accurate symbol-referenced callers (no audio module calling `ActionHandler.cs`!).
   - `loup doctor` and `loup init --dry-run` leave **no `.git/loup/` directory** behind.

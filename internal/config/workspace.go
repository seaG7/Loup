package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DomainStrategy tells internal/graph how to infer logical module/domain boundaries for a unit.
type DomainStrategy string

const (
	DomainPathBased DomainStrategy = "path"
	DomainUnityAsm  DomainStrategy = "unity-asmdef"
	DomainUnrealMod DomainStrategy = "unreal-module"
)

// WorkspaceUnit describes one detected build/project unit inside a repository (at root or nested depth 1..3).
type WorkspaceUnit struct {
	Root             string         `json:"root"` // "" for repo root, or POSIX relative path (e.g. "SampleGame/UnityProject")
	Kind             Archetype      `json:"kind"`
	Stacks           []string       `json:"stacks,omitempty"`
	HasCLITestRunner bool           `json:"has_cli_test_runner"`
	NeedsLockfile    bool           `json:"needs_lockfile"`
	NeedsCI          bool           `json:"needs_ci"`
	DomainStrategy   DomainStrategy `json:"domain_strategy"`
	ExcludeGlobs     []string       `json:"exclude_globs,omitempty"`
	VendoredGlobs    []string       `json:"vendored_globs,omitempty"`
	LockfileHints    []string       `json:"lockfile_hints,omitempty"`
}

// WorkspaceTopology is the unified, bounded (<5ms, symlink-safe) topological model of a repository.
type WorkspaceTopology struct {
	Kind                 Archetype       `json:"kind"`
	PrimaryRoot          string          `json:"primary_root,omitempty"` // Non-empty when 1 nested unit governs the repo
	Units                []WorkspaceUnit `json:"units,omitempty"`
	HasCLITestRunner     bool            `json:"has_cli_test_runner"`
	NeedsLockfile        bool            `json:"needs_lockfile"`
	NeedsCI              bool            `json:"needs_ci"`
	DefaultExcludeGlobs  []string        `json:"default_exclude_globs,omitempty"`
	DefaultVendoredGlobs []string        `json:"default_vendored_globs,omitempty"`
}

const (
	workspaceMaxDepth        = 3
	workspaceMaxDirs         = 512
	workspaceMaxEntriesPerDir = 2048
)

type cachedWorkspaceTopo struct {
	cachedAt    time.Time
	rootMtimeNs int64
	watchedStat map[string]int64 // root manifests + discovered unit roots mtimeNs
	topo        WorkspaceTopology
}

var (
	workspaceTopoCache sync.Map // map[cleanRoot string]cachedWorkspaceTopo
	workspaceTopoCount atomic.Int32
)

const (
	workspaceTopoCacheTTL = 2 * time.Second
	maxWorkspaceTopoCache = 64
)

func workspaceMtimeMap(cleanRoot string, topo WorkspaceTopology) map[string]int64 {
	m := make(map[string]int64, 4+len(topo.Units))
	for _, mf := range []string{"package.json", "go.work", "pnpm-workspace.yaml", "go.mod"} {
		if st, err := os.Stat(filepath.Join(cleanRoot, mf)); err == nil {
			m[mf] = st.ModTime().UnixNano()
		}
	}
	for _, u := range topo.Units {
		if u.Root == "" || u.Root == "." {
			continue
		}
		if st, err := os.Stat(filepath.Join(cleanRoot, filepath.FromSlash(u.Root))); err == nil {
			m["u:"+u.Root] = st.ModTime().UnixNano()
		}
	}
	return m
}

func workspaceMtimeMatches(cleanRoot string, want map[string]int64) bool {
	for k, wantNs := range want {
		rel := strings.TrimPrefix(k, "u:")
		st, err := os.Stat(filepath.Join(cleanRoot, filepath.FromSlash(rel)))
		if err != nil || st.ModTime().UnixNano() != wantNs {
			return false
		}
	}
	return true
}

// DiscoverWorkspace scans repoRoot up to depth 3 (symlink-safe, bounded by maxDirs=512)
// to discover root or nested Unity/Godot/Unreal/Mobile/Embedded/Web/Backend/Monorepo units.
// Short-TTL (2s) memoized in memory with root + manifest + unit-root mtime verification.
func DiscoverWorkspace(repoRoot string) WorkspaceTopology {
	if strings.TrimSpace(repoRoot) == "" {
		return WorkspaceTopology{Kind: ArchetypeBackend, HasCLITestRunner: true, NeedsLockfile: true, NeedsCI: true}
	}
	cleanRoot := filepath.Clean(repoRoot)
	var rootMtimeNs int64
	if st, err := os.Stat(cleanRoot); err == nil {
		rootMtimeNs = st.ModTime().UnixNano()
		if v, ok := workspaceTopoCache.Load(cleanRoot); ok {
			if c := v.(cachedWorkspaceTopo); c.rootMtimeNs == rootMtimeNs &&
				time.Since(c.cachedAt) <= workspaceTopoCacheTTL &&
				workspaceMtimeMatches(cleanRoot, c.watchedStat) {
				return c.topo
			}
		}
	}
	topo := discoverWorkspaceUncached(cleanRoot)
	if rootMtimeNs != 0 {
		if workspaceTopoCount.Load() >= maxWorkspaceTopoCache {
			workspaceTopoCache.Range(func(k, _ any) bool {
				workspaceTopoCache.Delete(k)
				return true
			})
			workspaceTopoCount.Store(0)
		}
		if _, loaded := workspaceTopoCache.Swap(cleanRoot, cachedWorkspaceTopo{
			cachedAt:    time.Now(),
			rootMtimeNs: rootMtimeNs,
			watchedStat: workspaceMtimeMap(cleanRoot, topo),
			topo:        topo,
		}); !loaded {
			workspaceTopoCount.Add(1)
		}
	}
	return topo
}

func discoverWorkspaceUncached(repoRoot string) WorkspaceTopology {

	isWorkspaceRoot := hasWorkspaceRootMarker(repoRoot)

	type queueItem struct {
		rel   string
		depth int
	}
	queue := []queueItem{{rel: "", depth: 0}}
	visitedDirs := 0

	var units []WorkspaceUnit

	for len(queue) > 0 && visitedDirs < workspaceMaxDirs {
		cur := queue[0]
		queue = queue[1:]
		visitedDirs++

		absDir := repoRoot
		if cur.rel != "" {
			absDir = filepath.Join(repoRoot, filepath.FromSlash(cur.rel))
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			continue
		}
		if len(entries) > workspaceMaxEntriesPerDir {
			entries = entries[:workspaceMaxEntriesPerDir]
		}

		// Detect unit at this directory
		if u, ok := detectUnitAtDir(repoRoot, cur.rel, entries); ok {
			units = append(units, u)
			// Never descend inside a detected game-engine unit (Assets/, Packages/, Content/, Source/ are internal)
			if u.Kind == ArchetypeUnity || u.Kind == ArchetypeGodot || u.Kind == ArchetypeUnreal {
				continue
			}
			// If root is a single concrete app/service (not a workspace root), still scan depth 1
			// only for mixed-stack sub-units (e.g. root has Makefile/README or workspace subdirs).
			if cur.depth >= 1 {
				continue
			}
		}

		if cur.depth >= workspaceMaxDepth {
			continue
		}
		for _, e := range entries {
			// Symlink-safe: NEVER follow symlinks (Red-Team P1-4)
			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if IsEngineCacheDirName(name) {
				continue
			}
			low := strings.ToLower(name)
			// Skip internal code/test/eval/doc trees that never host independent nested project roots
			// (allow top-level `src/` at depth 0 for `.NET` / multi-app `src/MyApp` layouts).
			if isInternalCodeTreeDir(low, cur.depth) {
				continue
			}
			childRel := name
			if cur.rel != "" {
				childRel = cur.rel + "/" + name
			}
			queue = append(queue, queueItem{rel: childRel, depth: cur.depth + 1})
		}
	}

	slices.SortFunc(units, func(a, b WorkspaceUnit) int {
		return strings.Compare(a.Root, b.Root)
	})

	var allExcludes []string
	var allVendored []string
	for _, u := range units {
		allExcludes = appendUniqueStrings(allExcludes, u.ExcludeGlobs...)
		allVendored = appendUniqueStrings(allVendored, u.VendoredGlobs...)
	}

	// Synthesize overall repository topology
	if isWorkspaceRoot || len(units) >= 2 {
		hasCLI := false
		needsLock := false
		for _, u := range units {
			if u.HasCLITestRunner {
				hasCLI = true
			}
			if u.NeedsLockfile {
				needsLock = true
			}
		}
		if len(units) == 0 {
			hasCLI = true
			needsLock = true
		}
		return WorkspaceTopology{
			Kind:                 ArchetypeMonorepo,
			Units:                units,
			HasCLITestRunner:     hasCLI,
			NeedsLockfile:        needsLock,
			NeedsCI:              true,
			DefaultExcludeGlobs:  allExcludes,
			DefaultVendoredGlobs: allVendored,
		}
	}

	if len(units) == 1 {
		u := units[0]
		return WorkspaceTopology{
			Kind:                 u.Kind,
			PrimaryRoot:          u.Root,
			Units:                units,
			HasCLITestRunner:     u.HasCLITestRunner,
			NeedsLockfile:        u.NeedsLockfile,
			NeedsCI:              u.NeedsCI,
			DefaultExcludeGlobs:  allExcludes,
			DefaultVendoredGlobs: allVendored,
		}
	}

	return WorkspaceTopology{
		Kind:             ArchetypePrototype,
		HasCLITestRunner: true,
		NeedsLockfile:    false,
		NeedsCI:          false,
	}
}

// UnitForPath returns the most specific WorkspaceUnit enclosing relPath (longest Root prefix wins).
func (wt WorkspaceTopology) UnitForPath(relPath string) (WorkspaceUnit, bool) {
	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	bestIdx := -1
	bestLen := -1
	for i, u := range wt.Units {
		if u.Root == "" {
			if bestLen < 0 {
				bestIdx = i
				bestLen = 0
			}
			continue
		}
		if norm == u.Root || strings.HasPrefix(norm, u.Root+"/") {
			if len(u.Root) > bestLen {
				bestIdx = i
				bestLen = len(u.Root)
			}
		}
	}
	if bestIdx < 0 {
		return WorkspaceUnit{}, false
	}
	return wt.Units[bestIdx], true
}

// StripPrimaryRoot removes PrimaryRoot/ (or matching unit root/) from relPath when present.
func (wt WorkspaceTopology) StripUnitRoot(relPath string) (unit WorkspaceUnit, stripped string, ok bool) {
	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	u, found := wt.UnitForPath(norm)
	if !found {
		return WorkspaceUnit{}, norm, false
	}
	if u.Root != "" {
		if after, cut := strings.CutPrefix(norm, u.Root+"/"); cut {
			return u, after, true
		}
	}
	return u, norm, true
}

func detectUnitAtDir(repoRoot, relDir string, entries []os.DirEntry) (WorkspaceUnit, bool) {
	absDir := repoRoot
	if relDir != "" {
		absDir = filepath.Join(repoRoot, filepath.FromSlash(relDir))
	}
	hasFile := func(sub string) bool {
		fi, err := os.Lstat(filepath.Join(absDir, filepath.FromSlash(sub)))
		return err == nil && !fi.IsDir() && fi.Mode()&os.ModeSymlink == 0
	}
	hasDir := func(sub string) bool {
		fi, err := os.Lstat(filepath.Join(absDir, filepath.FromSlash(sub)))
		return err == nil && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0
	}
	prefixGlobs := func(globs ...string) []string {
		out := make([]string, len(globs))
		for i, g := range globs {
			if relDir == "" {
				out[i] = g
			} else {
				out[i] = relDir + "/" + g
			}
		}
		return out
	}

	// 1. Unity (ProjectSettings/ProjectVersion.txt OR Assets/ + Packages/manifest.json)
	if hasFile("ProjectSettings/ProjectVersion.txt") || (hasDir("Assets") && hasFile("Packages/manifest.json")) {
		vendored := prefixGlobs("Assets/Plugins/**", "Assets/**/Plugins/**", "Assets/ThirdParty/**", "Assets/**/ThirdParty/**")
		if !hasLocalUnityAsmdefPackage(absDir) {
			vendored = append(vendored, prefixGlobs("Packages/**")...)
		}
		return WorkspaceUnit{
			Root:             relDir,
			Kind:             ArchetypeUnity,
			Stacks:           []string{"unity/csharp"},
			HasCLITestRunner: false,
			NeedsLockfile:    true,
			NeedsCI:          false,
			DomainStrategy:   DomainUnityAsm,
			ExcludeGlobs: prefixGlobs(
				"Library/**", "Temp/**", "Obj/**", "obj/**", "Logs/**", "UserSettings/**",
				"Builds/**", "Build/**", "BurstCache/**", "AddressableAssetsData/**",
				"SceneDependencyCache/**", "MemoryCaptures/**", "Recordings/**",
				"Assets/TextMesh Pro/**",
			),
			VendoredGlobs: vendored,
			LockfileHints: prefixGlobs("Packages/packages-lock.json"),
		}, true
	}

	// 2. Godot (project.godot)
	if hasFile("project.godot") {
		return WorkspaceUnit{
			Root:             relDir,
			Kind:             ArchetypeGodot,
			Stacks:           []string{"godot/gdscript"},
			HasCLITestRunner: false,
			NeedsLockfile:    false,
			NeedsCI:          false,
			DomainStrategy:   DomainPathBased,
			ExcludeGlobs:     prefixGlobs(".godot/**", ".import/**", "addons/**"),
			VendoredGlobs:    prefixGlobs("addons/**"),
		}, true
	}

	// 3. Unreal (*.uproject)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".uproject") {
			return WorkspaceUnit{
				Root:             relDir,
				Kind:             ArchetypeUnreal,
				Stacks:           []string{"unreal/cpp"},
				HasCLITestRunner: false,
				NeedsLockfile:    false,
				NeedsCI:          false,
				DomainStrategy:   DomainUnrealMod,
				ExcludeGlobs:     prefixGlobs("Intermediate/**", "Saved/**", "DerivedDataCache/**", "Binaries/**"),
				VendoredGlobs:    prefixGlobs("Plugins/**"),
			}, true
		}
	}

	// 4. Embedded firmware markers
	if hasFile("platformio.ini") || hasFile("west.yml") || (hasFile("sdkconfig") && hasFile("CMakeLists.txt")) {
		return WorkspaceUnit{
			Root:             relDir,
			Kind:             ArchetypeEmbedded,
			Stacks:           []string{"c/cpp"},
			HasCLITestRunner: false,
			NeedsLockfile:    false,
			NeedsCI:          false,
			DomainStrategy:   DomainPathBased,
		}, true
	}

	// 5. Mobile markers (Flutter / Android / iOS Xcode)
	if hasFile("pubspec.yaml") {
		isFlutter := false
		if raw, err := os.ReadFile(filepath.Join(absDir, "pubspec.yaml")); err == nil && strings.Contains(string(raw), "sdk: flutter") {
			isFlutter = true
		}
		if isFlutter {
			return WorkspaceUnit{
				Root:             relDir,
				Kind:             ArchetypeMobile,
				Stacks:           []string{"dart/flutter"},
				HasCLITestRunner: true,
				NeedsLockfile:    true,
				NeedsCI:          true,
				DomainStrategy:   DomainPathBased,
				VendoredGlobs:    prefixGlobs("ios/Pods/**"),
				LockfileHints:    prefixGlobs("pubspec.lock"),
			}, true
		}
	}
	for _, e := range entries {
		low := strings.ToLower(e.Name())
		if e.IsDir() && (strings.HasSuffix(low, ".xcodeproj") || strings.HasSuffix(low, ".xcworkspace")) {
			return WorkspaceUnit{
				Root:             relDir,
				Kind:             ArchetypeMobile,
				Stacks:           []string{"swift"},
				HasCLITestRunner: hasFile("Package.swift"),
				NeedsLockfile:    hasFile("Package.swift") || hasFile("Podfile"),
				NeedsCI:          true,
				DomainStrategy:   DomainPathBased,
				VendoredGlobs:    prefixGlobs("Pods/**", "Carthage/**"),
			}, true
		}
	}

	// 6. Web Frontend markers
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		l := strings.ToLower(e.Name())
		if strings.HasPrefix(l, "next.config.") || strings.HasPrefix(l, "vite.config.") ||
			strings.HasPrefix(l, "nuxt.config.") || strings.HasPrefix(l, "svelte.config.") ||
			strings.HasPrefix(l, "astro.config.") || strings.HasPrefix(l, "webpack.config.") ||
			strings.HasPrefix(l, "rspack.config.") || strings.HasPrefix(l, "remix.config.") || l == "angular.json" {
			return WorkspaceUnit{
				Root:             relDir,
				Kind:             ArchetypeWebFrontend,
				Stacks:           detectStacksInDir(absDir, entries),
				HasCLITestRunner: true,
				NeedsLockfile:    true,
				NeedsCI:          true,
				DomainStrategy:   DomainPathBased,
			}, true
		}
	}

	// 7. Standard language/build manifests (Go, Rust, Python, JS/TS, .NET, JVM, PHP, Ruby, Swift, Dart, Elixir, Zig, C/C++)
	if !hasAnyStackManifestEntries(entries) {
		return WorkspaceUnit{}, false
	}

	needsLock := true
	if hasFile("go.mod") && !hasFile("package.json") && !hasFile("Cargo.toml") && !hasFile("pyproject.toml") {
		if raw, err := os.ReadFile(filepath.Join(absDir, "go.mod")); err == nil {
			if !strings.Contains(string(raw), "\nrequire ") && !strings.Contains(string(raw), "\nrequire(") {
				needsLock = false
			}
		}
	} else if (hasFile("CMakeLists.txt") || hasFile("meson.build") || hasFile("build.zig")) &&
		!hasFile("package.json") && !hasFile("Cargo.toml") && !hasFile("go.mod") && !hasFile("pyproject.toml") {
		needsLock = false
	}

	kind := ArchetypeBackend
	if hasDir("cmd") && !hasDir("services") && !hasDir("apps") && !looksLikeGoService(absDir) {
		kind = ArchetypeCLIBot
	}
	return WorkspaceUnit{
		Root:             relDir,
		Kind:             kind,
		Stacks:           detectStacksInDir(absDir, entries),
		HasCLITestRunner: true,
		NeedsLockfile:    needsLock,
		NeedsCI:          true,
		DomainStrategy:   DomainPathBased,
	}, true
}

func hasWorkspaceRootMarker(repoRoot string) bool {
	hasFile := func(rel string) bool {
		fi, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		return err == nil && !fi.IsDir()
	}
	if hasFile("pnpm-workspace.yaml") || hasFile("turbo.json") || hasFile("nx.json") ||
		hasFile("lerna.json") || hasFile("go.work") || hasFile("settings.gradle") || hasFile("settings.gradle.kts") {
		return true
	}
	if hasFile("package.json") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil {
			var pkg struct {
				Workspaces any `json:"workspaces"`
			}
			if json.Unmarshal(raw, &pkg) == nil && isNonEmptyWorkspacesField(pkg.Workspaces) {
				return true
			}
		}
	}
	if hasFile("Cargo.toml") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "Cargo.toml")); err == nil && strings.Contains(string(raw), "[workspace]") {
			return true
		}
	}
	if hasFile("pyproject.toml") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "pyproject.toml")); err == nil && strings.Contains(string(raw), "[tool.uv.workspace]") {
			return true
		}
	}
	// Multi-project .NET solution (`>= 2` Project(...) entries in root *.sln)
	if entries, err := os.ReadDir(repoRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".sln") {
				if raw, rErr := os.ReadFile(filepath.Join(repoRoot, e.Name())); rErr == nil && strings.Count(string(raw), "Project(") >= 2 {
					return true
				}
			}
		}
	}
	return false
}

// isNonEmptyWorkspacesField checks npm/yarn/bun `"workspaces"` shapes:
// either a non-empty array (`["packages/*"]`) or an object with a non-empty `"packages"` array.
func isNonEmptyWorkspacesField(v any) bool {
	switch ws := v.(type) {
	case []any:
		return len(ws) > 0
	case map[string]any:
		if pkgs, ok := ws["packages"].([]any); ok && len(pkgs) > 0 {
			return true
		}
	}
	return false
}

// looksLikeGoService returns true for standard Go backend services (`cmd/server`, `cmd/api`,
// `cmd/worker`, `cmd/daemon`, `migrations/`, `proto/`) so they stay `ArchetypeBackend` instead of `cli-bot`.
func looksLikeGoService(absDir string) bool {
	for _, marker := range []string{"cmd/server", "cmd/api", "cmd/worker", "cmd/daemon", "migrations", "proto"} {
		if fi, err := os.Lstat(filepath.Join(absDir, filepath.FromSlash(marker))); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// hasLocalUnityAsmdefPackage reports whether `<unityDir>/Packages/<pkg>/**` (bounded depth 4)
// contains local studio `.asmdef` files.
func hasLocalUnityAsmdefPackage(unityAbsDir string) bool {
	pkgsDir := filepath.Join(unityAbsDir, "Packages")
	entries, err := os.ReadDir(pkgsDir)
	if err != nil {
		return false
	}
	type item struct {
		dir   string
		depth int
	}
	var q []item
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		q = append(q, item{dir: filepath.Join(pkgsDir, e.Name()), depth: 1})
	}
	visited := 0
	for len(q) > 0 && visited < 128 {
		cur := q[0]
		q = q[1:]
		visited++
		subs, err := os.ReadDir(cur.dir)
		if err != nil {
			continue
		}
		for _, se := range subs {
			if se.Type()&os.ModeSymlink != 0 {
				continue
			}
			if !se.IsDir() && strings.HasSuffix(strings.ToLower(se.Name()), ".asmdef") {
				return true
			}
			if se.IsDir() && cur.depth < 4 && !IsEngineCacheDirName(se.Name()) {
				q = append(q, item{dir: filepath.Join(cur.dir, se.Name()), depth: cur.depth + 1})
			}
		}
	}
	return false
}

func hasAnyStackManifestEntries(entries []os.DirEntry) bool {
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		switch low {
		case "go.mod", "package.json", "cargo.toml", "pyproject.toml", "requirements.txt",
			"setup.py", "setup.cfg", "pipfile", "deno.json", "deno.jsonc",
			"pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "gemfile",
			"mix.exs", "pubspec.yaml", "package.swift", "build.zig", "cmakelists.txt", "meson.build":
			return true
		}
		if strings.HasSuffix(low, ".sln") || strings.HasSuffix(low, ".csproj") || strings.HasSuffix(low, ".fsproj") {
			return true
		}
	}
	return false
}

func detectStacksInDir(absDir string, entries []os.DirEntry) []string {
	fileSet := make(map[string]bool, len(entries))
	hasCSProj := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		fileSet[low] = true
		if strings.HasSuffix(low, ".csproj") || strings.HasSuffix(low, ".sln") || strings.HasSuffix(low, ".fsproj") {
			hasCSProj = true
		}
	}
	hasAny := func(names ...string) bool {
		for _, n := range names {
			if fileSet[n] {
				return true
			}
		}
		return false
	}
	var stacks []string
	if hasAny("go.mod", "go.work") {
		stacks = append(stacks, "go")
	}
	if hasAny(".golangci.yml", ".golangci.yaml", ".golangci.toml") {
		stacks = append(stacks, "golangci-lint")
	}
	if hasAny("package.json", "pnpm-workspace.yaml", "tsconfig.json", "deno.json", "deno.jsonc") {
		stacks = append(stacks, "node/ts")
	}
	if hasAny("biome.json", "biome.jsonc") {
		stacks = append(stacks, "biome")
	}
	if hasAny("eslint.config.js", "eslint.config.mjs", "eslint.config.ts", ".eslintrc.json") {
		stacks = append(stacks, "eslint")
	}
	if hasAny("pyproject.toml", "uv.lock", "requirements.txt", "setup.py", "setup.cfg", "pipfile") {
		stacks = append(stacks, "python")
	}
	if hasAny("ruff.toml", ".ruff.toml") {
		stacks = append(stacks, "ruff")
	}
	if hasAny("cargo.toml") {
		stacks = append(stacks, "rust")
	}
	if hasAny("pom.xml", "build.gradle", "build.gradle.kts") {
		stacks = append(stacks, "java/kotlin")
	}
	if hasCSProj || hasAny("global.json", "directory.build.props") {
		stacks = append(stacks, "dotnet/csharp")
	}
	if hasAny("cmakelists.txt", "meson.build", "compile_commands.json") {
		stacks = append(stacks, "c/cpp")
	}
	if hasAny("composer.json") {
		stacks = append(stacks, "php")
	}
	if hasAny("gemfile") {
		stacks = append(stacks, "ruby")
	}
	if hasAny("package.swift") {
		stacks = append(stacks, "swift")
	}
	if hasAny("pubspec.yaml") {
		stacks = append(stacks, "dart/flutter")
	}
	if hasAny("mix.exs") {
		stacks = append(stacks, "elixir")
	}
	if hasAny("build.zig") {
		stacks = append(stacks, "zig")
	}
	_ = absDir
	return stacks
}

func isInternalCodeTreeDir(low string, depth int) bool {
	if low == "src" {
		return depth >= 1
	}
	switch low {
	case "internal", "pkg", "cmd", "include", "test", "tests", "testdata",
		"fixtures", "docs", "doc", "scripts", "tools", "assets", "resources",
		"static", "public", "migrations", "eval", "action", "examples", "samples":
		return true
	}
	return false
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, it := range items {
		if it == "" || slices.Contains(dst, it) {
			continue
		}
		dst = append(dst, it)
	}
	return dst
}

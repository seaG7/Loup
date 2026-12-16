package config

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Archetype classifies a repository's structural workflow from fast root markers
// so Loup adapts indexing, test hints, risk scoring, domains, and doctor checks
// automatically without requiring manual loup.toml overrides.
type Archetype string

const (
	ArchetypeUnity       Archetype = "unity"
	ArchetypeGodot       Archetype = "godot"
	ArchetypeUnreal      Archetype = "unreal"
	ArchetypeMonorepo    Archetype = "monorepo"
	ArchetypeWebFrontend Archetype = "web-frontend"
	ArchetypeCLIBot      Archetype = "cli-bot"
	ArchetypeBackend     Archetype = "backend"
	ArchetypePrototype   Archetype = "prototype"
)

// ArchetypeInfo describes inferred defaults for a detected repository archetype.
type ArchetypeInfo struct {
	Kind                Archetype
	HasCLITestRunner    bool
	NeedsLockfile       bool
	NeedsCI             bool
	DefaultExcludeGlobs []string
}

// DetectArchetype inspects root-level markers in repoRoot in <1ms (never recursing into subtrees).
func DetectArchetype(repoRoot string) ArchetypeInfo {
	if strings.TrimSpace(repoRoot) == "" {
		return ArchetypeInfo{Kind: ArchetypeBackend, HasCLITestRunner: true, NeedsLockfile: true, NeedsCI: true}
	}
	hasFile := func(rel string) bool {
		fi, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		return err == nil && !fi.IsDir()
	}
	hasDir := func(rel string) bool {
		fi, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		return err == nil && fi.IsDir()
	}

	// 1. Unity (ProjectSettings/ProjectVersion.txt OR Assets/ + Packages/manifest.json)
	if hasFile("ProjectSettings/ProjectVersion.txt") || (hasDir("Assets") && hasFile("Packages/manifest.json")) {
		return ArchetypeInfo{
			Kind:             ArchetypeUnity,
			HasCLITestRunner: false,
			NeedsLockfile:    true, // Packages/packages-lock.json
			NeedsCI:          false,
			DefaultExcludeGlobs: []string{
				"Library/**", "Temp/**", "Obj/**", "Logs/**", "UserSettings/**", "Builds/**",
				"Assets/TextMesh Pro/**",
			},
		}
	}

	// 2. Godot (project.godot)
	if hasFile("project.godot") {
		return ArchetypeInfo{
			Kind:             ArchetypeGodot,
			HasCLITestRunner: false,
			NeedsLockfile:    false,
			NeedsCI:          false,
			DefaultExcludeGlobs: []string{
				".godot/**", ".import/**", "addons/**",
			},
		}
	}

	// 3. Unreal (*.uproject at root)
	entries, _ := os.ReadDir(repoRoot)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".uproject") {
			return ArchetypeInfo{
				Kind:             ArchetypeUnreal,
				HasCLITestRunner: false,
				NeedsLockfile:    false,
				NeedsCI:          false,
				DefaultExcludeGlobs: []string{
					"Intermediate/**", "Saved/**", "DerivedDataCache/**", "Binaries/**",
				},
			}
		}
	}

	// 4. Monorepo workspace markers (root OR package.json#workspaces / Cargo.toml#[workspace] / settings.gradle)
	isWorkspaceRoot := hasFile("pnpm-workspace.yaml") || hasFile("turbo.json") || hasFile("nx.json") ||
		hasFile("lerna.json") || hasFile("go.work") || hasFile("settings.gradle") || hasFile("settings.gradle.kts")
	if !isWorkspaceRoot && hasFile("package.json") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil && strings.Contains(string(raw), `"workspaces"`) {
			isWorkspaceRoot = true
		}
	}
	if !isWorkspaceRoot && hasFile("Cargo.toml") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "Cargo.toml")); err == nil && strings.Contains(string(raw), "[workspace]") {
			isWorkspaceRoot = true
		}
	}
	// Depth-1 mixed-stack / nested engine scan (catches backend/ + frontend/ + mobile/ and client/Assets/ monorepos!)
	subManifestDirs := 0
	var nestedEngineExcludes []string
	for _, e := range entries {
		if !e.IsDir() || IsEngineCacheDirName(e.Name()) {
			continue
		}
		sub := e.Name()
		if hasFile(sub+"/ProjectSettings/ProjectVersion.txt") || (hasDir(sub+"/Assets") && hasFile(sub+"/Packages/manifest.json")) {
			subManifestDirs++
			nestedEngineExcludes = append(nestedEngineExcludes, sub+"/Library/**", sub+"/Temp/**", sub+"/Obj/**", sub+"/Logs/**", sub+"/Builds/**")
			continue
		}
		if hasFile(sub + "/project.godot") {
			subManifestDirs++
			nestedEngineExcludes = append(nestedEngineExcludes, sub+"/.godot/**", sub+"/addons/**")
			continue
		}
		if hasAnyStackManifest(filepath.Join(repoRoot, sub)) {
			subManifestDirs++
		}
	}
	if isWorkspaceRoot || subManifestDirs >= 2 {
		return ArchetypeInfo{
			Kind:                ArchetypeMonorepo,
			HasCLITestRunner:    true,
			NeedsLockfile:       true,
			NeedsCI:             true,
			DefaultExcludeGlobs: nestedEngineExcludes,
		}
	}

	// 5. Frontend framework markers
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		l := strings.ToLower(e.Name())
		if strings.HasPrefix(l, "next.config.") || strings.HasPrefix(l, "vite.config.") ||
			strings.HasPrefix(l, "nuxt.config.") || strings.HasPrefix(l, "svelte.config.") ||
			strings.HasPrefix(l, "astro.config.") || l == "angular.json" {
			return ArchetypeInfo{Kind: ArchetypeWebFrontend, HasCLITestRunner: true, NeedsLockfile: true, NeedsCI: true}
		}
	}

	// 6. Standard package/dependency manifests (including .NET, Swift, Zig, C/C++, or single depth-1 subproject)
	hasPkgManifest := hasAnyStackManifest(repoRoot) || subManifestDirs == 1
	if !hasPkgManifest {
		// Standalone scripts / early prototype without a package manager lockfile ecosystem.
		return ArchetypeInfo{Kind: ArchetypePrototype, HasCLITestRunner: true, NeedsLockfile: false, NeedsCI: false}
	}

	// Detect lockfile-less ecosystems (stdlib-only Go, C/C++ CMake, Zig)
	needsLock := true
	if hasFile("go.mod") && !hasFile("package.json") && !hasFile("Cargo.toml") && !hasFile("pyproject.toml") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod")); err == nil {
			if !strings.Contains(string(raw), "\nrequire ") && !strings.Contains(string(raw), "\nrequire(") {
				needsLock = false
			}
		}
	} else if (hasFile("CMakeLists.txt") || hasFile("meson.build") || hasFile("build.zig")) &&
		!hasFile("package.json") && !hasFile("Cargo.toml") && !hasFile("go.mod") && !hasFile("pyproject.toml") {
		needsLock = false
	}

	if hasDir("cmd") && !hasDir("services") && !hasDir("apps") {
		return ArchetypeInfo{Kind: ArchetypeCLIBot, HasCLITestRunner: true, NeedsLockfile: needsLock, NeedsCI: true, DefaultExcludeGlobs: nestedEngineExcludes}
	}
	return ArchetypeInfo{Kind: ArchetypeBackend, HasCLITestRunner: true, NeedsLockfile: needsLock, NeedsCI: true, DefaultExcludeGlobs: nestedEngineExcludes}
}

func hasAnyStackManifest(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		switch low {
		case "go.mod", "package.json", "cargo.toml", "pyproject.toml", "requirements.txt",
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

// IsEngineCacheDirName reports whether a directory basename is a build/engine/cache folder
// that should never be traversed during manifest discovery or code indexing.
func IsEngineCacheDirName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch strings.ToLower(name) {
	case "node_modules", "vendor", "dist", "build", "builds", "target", "out", "__pycache__",
		"library", "temp", "obj", "bin", "logs", "usersettings",
		"intermediate", "saved", "deriveddatacache", "binaries",
		"venv", "env", "site-packages":
		return true
	}
	return false
}

// IsEngineOrIDEAssetPath reports whether relPath is a serialized game-engine asset or IDE project
// file (Unity/Godot/Unreal/MSBuild) that is mechanical data rather than behavioral source code.
func IsEngineOrIDEAssetPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	base := path.Base(p)
	if base == "packages-lock.json" || base == "project.godot" {
		return true
	}
	for _, suf := range []string{
		".meta", ".unity", ".prefab", ".asset", ".mat", ".anim", ".controller",
		".overridecontroller", ".shadergraph", ".shadersubgraph", ".rendertexture",
		".lighting", ".preset", ".physicmaterial", ".physicsmaterial2d", ".mixer",
		".guiskin", ".fontsettings", ".terrainlayer", ".spriteatlas", ".spriteatlasv2",
		".csproj", ".sln", ".vbproj", ".fsproj", ".vcxproj", ".vcxproj.filters",
		".tscn", ".tres", ".import", ".uid",
		".uasset", ".umap", ".uproject", ".uplugin",
	} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

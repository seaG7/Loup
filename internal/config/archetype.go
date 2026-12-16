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

	// 4. Monorepo workspace markers
	if hasFile("pnpm-workspace.yaml") || hasFile("turbo.json") || hasFile("nx.json") ||
		hasFile("lerna.json") || hasFile("go.work") {
		return ArchetypeInfo{Kind: ArchetypeMonorepo, HasCLITestRunner: true, NeedsLockfile: true, NeedsCI: true}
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

	// 6. Standard package/dependency manifests -> backend or CLI/bot
	hasPkgManifest := hasFile("go.mod") || hasFile("package.json") || hasFile("Cargo.toml") ||
		hasFile("pyproject.toml") || hasFile("requirements.txt") || hasFile("pom.xml") ||
		hasFile("build.gradle") || hasFile("build.gradle.kts") || hasFile("composer.json") ||
		hasFile("Gemfile") || hasFile("mix.exs") || hasFile("pubspec.yaml")
	if !hasPkgManifest {
		// Standalone scripts / C/C++ / early prototype without a package manager lockfile ecosystem.
		return ArchetypeInfo{Kind: ArchetypePrototype, HasCLITestRunner: true, NeedsLockfile: false, NeedsCI: false}
	}

	// Detect Go stdlib-only repos (go.mod without any `require` block -> go.sum doesn't exist by design).
	needsLock := true
	if hasFile("go.mod") && !hasFile("package.json") && !hasFile("Cargo.toml") && !hasFile("pyproject.toml") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod")); err == nil {
			if !strings.Contains(string(raw), "\nrequire ") && !strings.Contains(string(raw), "\nrequire(") {
				needsLock = false
			}
		}
	}

	if hasDir("cmd") && !hasDir("services") && !hasDir("apps") {
		return ArchetypeInfo{Kind: ArchetypeCLIBot, HasCLITestRunner: true, NeedsLockfile: needsLock, NeedsCI: true}
	}
	return ArchetypeInfo{Kind: ArchetypeBackend, HasCLITestRunner: true, NeedsLockfile: needsLock, NeedsCI: true}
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

package config

import (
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
	ArchetypeMobile      Archetype = "mobile"
	ArchetypeEmbedded    Archetype = "embedded"
	ArchetypeCLIBot      Archetype = "cli-bot"
	ArchetypeBackend     Archetype = "backend"
	ArchetypePrototype   Archetype = "prototype"
)

// ArchetypeInfo describes inferred defaults for a detected repository archetype.
type ArchetypeInfo struct {
	Kind                 Archetype
	ProjectRoot          string // Non-empty when a single nested project unit governs the repository
	HasCLITestRunner     bool
	NeedsLockfile        bool
	NeedsCI              bool
	DefaultExcludeGlobs  []string
	DefaultVendoredGlobs []string
}

// DetectArchetype inspects workspace markers in repoRoot (depth <= 3, symlink-safe, <5ms)
// via the unified DiscoverWorkspace topology engine.
func DetectArchetype(repoRoot string) ArchetypeInfo {
	topo := DiscoverWorkspace(repoRoot)
	return ArchetypeInfo{
		Kind:                 topo.Kind,
		ProjectRoot:          topo.PrimaryRoot,
		HasCLITestRunner:     topo.HasCLITestRunner,
		NeedsLockfile:        topo.NeedsLockfile,
		NeedsCI:              topo.NeedsCI,
		DefaultExcludeGlobs:  topo.DefaultExcludeGlobs,
		DefaultVendoredGlobs: topo.DefaultVendoredGlobs,
	}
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

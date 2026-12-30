package config

import (
	"path"
	"path/filepath"
	"strings"
)

// FileRole classifies a repository-relative path into one of 4 orthogonal lifecycle roles
// so Loup never wastes indexing/verification/profiling effort on third-party code or engine assets.
type FileRole uint8

const (
	RoleFirstParty FileRole = iota // Human/AI-authored repository source, scripts, tests, docs
	RoleVendored                   // Checked-in third-party dependencies (vendor/, third_party/, Pods/, etc.)
	RoleGenerated                  // Compiler/codegen output (*.pb.go, *.generated.cs, *.g.dart, *.min.js)
	RoleAsset                      // Binary/serialized engine assets, IDE project files, lockfiles
)

// ClassifyFileRole returns the universal lifecycle role of relPath independent of repo archetype.
// Note: Unity's `Packages/**` and `Assets/Plugins/**` are handled via unit-scoped `DefaultVendoredGlobs`
// (never case-insensitively matching lowercase JS/TS monorepo `packages/`!).
func ClassifyFileRole(relPath string) FileRole {
	p := strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(relPath)), `\`, "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return RoleFirstParty
	}
	if IsEngineOrIDEAssetPath(p) {
		return RoleAsset
	}
	low := strings.ToLower(p)
	base := path.Base(low)

	// 1. Universal lockfiles & binary media assets
	switch base {
	case "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
		"bun.lock", "bun.lockb", "cargo.lock", "uv.lock", "poetry.lock",
		"gemfile.lock", "composer.lock", "packages.lock.json", "packages-lock.json",
		"gradle.lockfile", "mix.lock", "rebar.lock", "podfile.lock", "flake.lock":
		return RoleAsset
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tga", ".psd", ".exr", ".hdr",
		".raw", ".r16", ".dds", ".ktx", ".ktx2", ".astc", ".mesh", ".cubemap", ".terrain", ".lighting", ".bank", ".fsb",
		".fbx", ".obj", ".blend", ".blend1", ".dae", ".glb", ".gltf", ".vox",
		".wav", ".ogg", ".mp3", ".flac", ".aiff", ".mp4", ".webm", ".mov",
		".ttf", ".otf", ".woff", ".woff2", ".pdf", ".zip", ".tar", ".gz", ".7z",
		".dll", ".so", ".dylib", ".exe", ".a", ".lib", ".pdb", ".bytes":
		return RoleAsset
	}

	// 2. Universal third-party/vendored directory segments (strictly safe across Go, C/C++, iOS, JS, Python, Rust)
	padded := "/" + low
	for _, seg := range []string{
		"/vendor/", "/third_party/", "/third-party/", "/3rdparty/", "/3rd_party/",
		"/pods/", "/carthage/", "/node_modules/", "/bower_components/",
		"/assets/textmesh pro/", "/.venv/", "/venv/",
	} {
		if strings.Contains(padded, seg) {
			return RoleVendored
		}
	}
	// Top-level C/C++/multi-repo external dependency dirs only (never match first-party `internal/external/` or `src/external/`!).
	if strings.HasPrefix(low, "external/") || strings.HasPrefix(low, "extern/") {
		return RoleVendored
	}
	// Case-sensitive Unity third-party folders under `Assets/` (never match lowercase web `frontend/assets/plugins/`!).
	if idx := strings.Index("/"+p, "/Assets/"); idx >= 0 {
		subLow := strings.ToLower(("/" + p)[idx+len("/Assets"):])
		if strings.Contains(subLow, "/plugins/") || strings.Contains(subLow, "/thirdparty/") {
			return RoleVendored
		}
	}
	// Case-sensitive known third-party Unity UPM packages (`Packages/com.unity.*`, `Packages/com.jetbrains.*`),
	// preserving first-party studio `Packages/com.mystudio.*` packages!
	if strings.HasPrefix(p, "Packages/com.unity.") || strings.Contains(p, "/Packages/com.unity.") ||
		strings.HasPrefix(p, "Packages/com.jetbrains.") || strings.Contains(p, "/Packages/com.jetbrains.") {
		return RoleVendored
	}

	// 3. Universal generated code suffixes
	for _, suf := range []string{
		".pb.go", "_grpc.pb.go", ".sql.go", "_gen.go", ".gen.go",
		"_pb2.py", "_pb2_grpc.py", ".generated.py",
		".generated.ts", ".generated.js", ".generated.go", ".generated.cs",
		".g.cs", ".g.i.cs", ".designer.cs", ".g.dart", ".freezed.dart",
		".snap", ".min.js", ".min.mjs", ".min.cjs", ".min.css", ".bundle.js", ".map",
	} {
		if strings.HasSuffix(base, suf) {
			return RoleGenerated
		}
	}
	return RoleFirstParty
}

// IsVendoredPath reports whether relPath is third-party/vendored code.
func IsVendoredPath(relPath string) bool {
	return ClassifyFileRole(relPath) == RoleVendored
}

// IsGeneratedPath reports whether relPath is auto-generated source code.
func IsGeneratedPath(relPath string) bool {
	return ClassifyFileRole(relPath) == RoleGenerated
}

// IsMinifiedJSContent detects minified/bundled third-party JavaScript blobs by content
// (`.js`/`.mjs`/`.cjs`, >= 4 KiB, average line length > 250 bytes across the first 8 KiB)
// so minified SDKs under `public/` never choke AST parsers or inflate `oversized_files`,
// while unminified first-party scripts (`public/sw.js`, `static/app.js`) remain fully indexed.
func IsMinifiedJSContent(relPath string, raw []byte) bool {
	if len(raw) < 4096 {
		return false
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext != ".js" && ext != ".mjs" && ext != ".cjs" {
		return false
	}
	sample := raw
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	lines := 1
	for _, b := range sample {
		if b == '\n' {
			lines++
		}
	}
	return len(sample)/lines > 250
}

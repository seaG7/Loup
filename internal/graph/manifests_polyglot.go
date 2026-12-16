package graph

import (
	"cmp"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type phpPSR4Prefix struct {
	prefix string // normalized lowercase namespace prefix ending with `/` (e.g. "app/")
	dir    string // POSIX relative directory (e.g. "src")
}

func discoverRustCrates(repoRoot string) map[string]string {
	crates := make(map[string]string)
	visited := make(map[string]bool)
	var readCrate func(dir string)
	readCrate = func(dir string) {
		dir = strings.Trim(filepath.ToSlash(dir), "/")
		if dir == "." {
			dir = ""
		}
		if visited[dir] {
			return
		}
		visited[dir] = true
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(dir), "Cargo.toml"))
		if err != nil {
			return
		}
		var cargo struct {
			Package struct {
				Name string `toml:"name"`
			} `toml:"package"`
			Lib struct {
				Path string `toml:"path"`
			} `toml:"lib"`
			Workspace struct {
				Members []string `toml:"members"`
			} `toml:"workspace"`
		}
		if err := toml.Unmarshal(raw, &cargo); err != nil {
			return
		}
		if cargo.Package.Name != "" {
			name := strings.ReplaceAll(cargo.Package.Name, "-", "_")
			srcDir := "src"
			if cargo.Lib.Path != "" {
				lp := path.Dir(filepath.ToSlash(cargo.Lib.Path))
				if lp != "." && lp != "" {
					srcDir = lp
				} else {
					srcDir = ""
				}
			}
			if dir != "" {
				srcDir = path.Join(dir, srcDir)
			}
			crates[name] = srcDir
		}
		for _, member := range cargo.Workspace.Members {
			m := strings.Trim(filepath.ToSlash(strings.TrimSpace(member)), "/")
			if m == "" || strings.HasPrefix(m, "!") {
				continue
			}
			pattern := m
			if dir != "" {
				pattern = dir + "/" + m
			}
			for _, rel := range expandWorkspacePattern(repoRoot, pattern) {
				readCrate(rel)
			}
		}
	}
	readCrate("")
	for _, parent := range []string{"crates", "packages", "services", "libs"} {
		entries, err := os.ReadDir(filepath.Join(repoRoot, parent))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				readCrate(parent + "/" + e.Name())
			}
		}
	}
	return crates
}

// expandWorkspacePattern expands literal paths, single-level `*` globs, AND recursive `**` patterns
// (e.g. pnpm `packages/**`, Cargo `crates/**`) cleanly without missing nested packages!
func expandWorkspacePattern(repoRoot, pattern string) []string {
	pat := strings.Trim(filepath.ToSlash(strings.TrimSpace(pattern)), "/")
	if pat == "" || strings.HasPrefix(pat, "!") {
		return nil
	}
	if strings.HasSuffix(pat, "/**") {
		base := strings.TrimSuffix(pat, "/**")
		var out []string
		walkManifestDirs(filepath.Join(repoRoot, filepath.FromSlash(base)), 4, func(relSub string) {
			if relSub == "" {
				out = append(out, base)
			} else {
				out = append(out, path.Join(base, relSub))
			}
		})
		return out
	}
	if strings.ContainsAny(pat, "*?[") {
		matches, _ := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(pat)))
		var out []string
		for _, m := range matches {
			if rel, err := filepath.Rel(repoRoot, m); err == nil && filepath.IsLocal(rel) {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return out
	}
	clean := filepath.Clean(filepath.FromSlash(pat))
	if filepath.IsLocal(clean) {
		return []string{filepath.ToSlash(clean)}
	}
	return nil
}

func discoverPythonSourceRoots(repoRoot string, byFile map[string]uint32) []string {
	seen := map[string]bool{"": true, "src/": true}
	roots := []string{"", "src/"}
	addRoot := func(dir string) {
		dir = strings.Trim(filepath.ToSlash(strings.TrimSpace(dir)), "/")
		if dir == "" || dir == "." {
			return
		}
		pref := dir + "/"
		if !seen[pref] && len(roots) < 64 {
			seen[pref] = true
			roots = append(roots, pref)
		}
	}
	if repoRoot != "" {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "pyproject.toml")); err == nil {
			var py struct {
				Tool struct {
					Poetry struct {
						Packages []struct {
							From string `toml:"from"`
						} `toml:"packages"`
					} `toml:"poetry"`
					Setuptools struct {
						Packages struct {
							Find struct {
								Where []string `toml:"where"`
							} `toml:"find"`
						} `toml:"packages"`
					} `toml:"setuptools"`
					UV struct {
						Workspace struct {
							Members []string `toml:"members"`
						} `toml:"workspace"`
					} `toml:"uv"`
					Pytest struct {
						IniOptions struct {
							Pythonpath []string `toml:"pythonpath"`
						} `toml:"ini_options"`
					} `toml:"pytest"`
				} `toml:"tool"`
			}
			if toml.Unmarshal(raw, &py) == nil {
				for _, p := range py.Tool.Poetry.Packages {
					addRoot(p.From)
				}
				for _, w := range py.Tool.Setuptools.Packages.Find.Where {
					addRoot(w)
				}
				for _, pp := range py.Tool.Pytest.IniOptions.Pythonpath {
					addRoot(pp)
				}
				for _, mem := range py.Tool.UV.Workspace.Members {
					for _, relSlash := range expandWorkspacePattern(repoRoot, mem) {
						addRoot(relSlash)
						addRoot(path.Join(relSlash, "src"))
					}
				}
			}
		}
	}
	var initFiles []string
	for fp := range byFile {
		if path.Base(fp) == "__init__.py" {
			initFiles = append(initFiles, fp)
		}
	}
	slices.Sort(initFiles)
	for _, fp := range initFiles {
		pkgDir := path.Dir(fp)
		parent := path.Dir(pkgDir)
		if parent != "." && parent != "" {
			if _, parentIsPkg := byFile[path.Join(parent, "__init__.py")]; !parentIsPkg {
				addRoot(parent)
			}
		}
	}
	return roots
}

// discoverJSWorkspaces resolves monorepo workspace package names (`@acme/auth` -> `packages/auth`)
// from root package.json `workspaces`, pnpm-workspace.yaml (including `packages/**`!), and standard workspace directories.
func discoverJSWorkspaces(repoRoot string) map[string]tsWorkspacePkg {
	pkgs := make(map[string]tsWorkspacePkg)
	var patterns []string
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil {
		var rootPkg struct {
			Workspaces any `json:"workspaces"`
		}
		if json.Unmarshal(raw, &rootPkg) == nil {
			switch w := rootPkg.Workspaces.(type) {
			case []any:
				for _, item := range w {
					if s, ok := item.(string); ok {
						patterns = append(patterns, s)
					}
				}
			case map[string]any:
				if arr, ok := w["packages"].([]any); ok {
					for _, item := range arr {
						if s, ok := item.(string); ok {
							patterns = append(patterns, s)
						}
					}
				}
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "pnpm-workspace.yaml")); err == nil {
		inPackages := false
		for line := range strings.SplitSeq(string(raw), "\n") {
			t := strings.TrimSpace(stripYAMLInlineComment(line))
			if t == "" {
				continue
			}
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(t, ":") {
				inPackages = t == "packages:"
				continue
			}
			if inPackages && strings.HasPrefix(t, "- ") {
				p := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "- ")), `"'`)
				if p != "" && !strings.HasPrefix(p, "!") {
					patterns = append(patterns, p)
				}
			}
		}
	}
	patterns = append(patterns, "packages/*", "apps/*", "libs/*", "services/*")
	seenDir := make(map[string]bool)
	for _, pat := range patterns {
		for _, relSlash := range expandWorkspacePattern(repoRoot, pat) {
			if seenDir[relSlash] {
				continue
			}
			seenDir[relSlash] = true
			m := filepath.Join(repoRoot, filepath.FromSlash(relSlash))
			rawPkg, rErr := os.ReadFile(filepath.Join(m, "package.json"))
			if rErr != nil {
				continue
			}
			var meta struct {
				Name    string `json:"name"`
				Main    string `json:"main"`
				Module  string `json:"module"`
				Exports any    `json:"exports"`
			}
			if json.Unmarshal(rawPkg, &meta) != nil || meta.Name == "" {
				continue
			}
			exports := parsePackageJSONExports(meta.Exports)
			entry := strings.TrimPrefix(filepath.ToSlash(cmp.Or(exports["."], meta.Module, meta.Main)), "./")
			pkgs[meta.Name] = tsWorkspacePkg{dir: relSlash, entry: entry, exports: exports}
		}
	}
	return pkgs
}

func parsePackageJSONExports(raw any) map[string]string {
	if raw == nil {
		return nil
	}
	out := make(map[string]string)
	var pickTarget func(v any) string
	pickTarget = func(v any) string {
		switch x := v.(type) {
		case string:
			return strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(x)), "./")
		case map[string]any:
			for _, cond := range []string{"types", "import", "module", "default", "require"} {
				if val, ok := x[cond]; ok {
					if t := pickTarget(val); t != "" {
						return t
					}
				}
			}
		case []any:
			for _, item := range x {
				if t := pickTarget(item); t != "" {
					return t
				}
			}
		}
		return ""
	}
	switch e := raw.(type) {
	case string:
		if t := pickTarget(e); t != "" {
			out["."] = t
		}
	case map[string]any:
		hasSubpath := false
		for k := range e {
			if strings.HasPrefix(k, ".") {
				hasSubpath = true
				break
			}
		}
		if !hasSubpath {
			if t := pickTarget(e); t != "" {
				out["."] = t
			}
			return out
		}
		for k, v := range e {
			if t := pickTarget(v); t != "" {
				out[k] = t
			}
		}
	}
	return out
}

// discoverPHPPSR4 parses root `composer.json` PSR-4 `autoload` and `autoload-dev` namespace mappings.
func discoverPHPPSR4(repoRoot string) []phpPSR4Prefix {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "composer.json"))
	if err != nil {
		return nil
	}
	var comp struct {
		Autoload struct {
			PSR4 map[string]any `json:"psr-4"`
		} `json:"autoload"`
		AutoloadDev struct {
			PSR4 map[string]any `json:"psr-4"`
		} `json:"autoload-dev"`
	}
	if json.Unmarshal(raw, &comp) != nil {
		return nil
	}
	var out []phpPSR4Prefix
	addMap := func(m map[string]any) {
		for ns, v := range m {
			pref := strings.ToLower(strings.Trim(strings.ReplaceAll(ns, `\`, "/"), "/")) + "/"
			if pref == "/" {
				continue
			}
			addDir := func(d string) {
				d = strings.Trim(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(d)), "./"), "/")
				if d != "" {
					out = append(out, phpPSR4Prefix{prefix: pref, dir: d})
				}
			}
			switch x := v.(type) {
			case string:
				addDir(x)
			case []any:
				for _, item := range x {
					if s, ok := item.(string); ok {
						addDir(s)
					}
				}
			}
		}
	}
	addMap(comp.Autoload.PSR4)
	addMap(comp.AutoloadDev.PSR4)
	slices.SortFunc(out, func(a, b phpPSR4Prefix) int {
		if c := cmp.Compare(len(b.prefix), len(a.prefix)); c != 0 {
			return c
		}
		return cmp.Compare(a.prefix, b.prefix)
	})
	return out
}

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
	"golang.org/x/mod/modfile"
)

func discoverGoModules(repoRoot string) []goModuleEntry {
	seen := make(map[string]bool)
	var out []goModuleEntry
	addMod := func(dir string) {
		dir = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(dir)), "./")
		if dir == "." {
			dir = ""
		}
		if seen[dir] {
			return
		}
		p := filepath.Join(repoRoot, filepath.FromSlash(dir), "go.mod")
		raw, err := os.ReadFile(p)
		if err != nil {
			return
		}
		if mp := modfile.ModulePath(raw); mp != "" {
			seen[dir] = true
			out = append(out, goModuleEntry{modPath: mp, dir: dir})
		}
	}
	addMod("")
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "go.work")); err == nil {
		if wf, err := modfile.ParseWork("go.work", raw, nil); err == nil {
			for _, u := range wf.Use {
				addMod(u.Path)
			}
		}
	}
	// Also discover nested go.mod modules up to depth 4 (monorepo services/packages without go.work)!
	walkManifestDirs(repoRoot, 4, func(relDir string) {
		addMod(relDir)
	})
	// Longest module path first so nested modules win over root module prefix!
	slices.SortFunc(out, func(a, b goModuleEntry) int {
		if c := cmp.Compare(len(b.modPath), len(a.modPath)); c != 0 {
			return c
		}
		return cmp.Compare(a.modPath, b.modPath)
	})
	return out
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
		// Actually walk Cargo.toml [workspace].members (including glob patterns like `core/*`, `bins/*`)!
		for _, member := range cargo.Workspace.Members {
			m := strings.Trim(filepath.ToSlash(strings.TrimSpace(member)), "/")
			if m == "" || strings.HasPrefix(m, "!") {
				continue
			}
			base := dir
			pattern := m
			if base != "" {
				pattern = base + "/" + m
			}
			if strings.ContainsAny(pattern, "*?[") {
				matches, _ := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(pattern)))
				for _, match := range matches {
					if rel, rErr := filepath.Rel(repoRoot, match); rErr == nil && filepath.IsLocal(rel) {
						readCrate(filepath.ToSlash(rel))
					}
				}
			} else {
				cleanMem := filepath.Clean(filepath.FromSlash(pattern))
				if filepath.IsLocal(cleanMem) {
					readCrate(filepath.ToSlash(cleanMem))
				}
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

func readTSConfigPaths(repoRoot string, workspaces map[string]tsWorkspacePkg) (string, []tsPathRule) {
	baseURL, rules := readSingleTSConfig(repoRoot, "", "tsconfig.json", "", workspaces, 0)
	// Also discover nested tsconfig*.json files up to depth 4 across monorepo packages/apps/services!
	walkManifestDirs(repoRoot, 4, func(relDir string) {
		if relDir == "" {
			return
		}
		for _, name := range []string{"tsconfig.json", "tsconfig.app.json", "tsconfig.base.json"} {
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(relDir), name)); err == nil {
				_, subRules := readSingleTSConfig(repoRoot, relDir, name, relDir, workspaces, 0)
				rules = append(rules, subRules...)
			}
		}
	})
	// Most specific scopeDir first so nested `apps/web/tsconfig.json` ALWAYS overrides root `tsconfig.json`!
	slices.SortStableFunc(rules, func(a, b tsPathRule) int {
		if c := cmp.Compare(len(b.scopeDir), len(a.scopeDir)); c != 0 {
			return c
		}
		if a.scopeDir != b.scopeDir {
			return cmp.Compare(a.scopeDir, b.scopeDir)
		}
		return cmp.Compare(len(b.prefix), len(a.prefix))
	})
	return baseURL, rules
}

func walkManifestDirs(repoRoot string, maxDepth int, visit func(relDir string)) {
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		if depth > maxDepth {
			return
		}
		dir := repoRoot
		if rel != "" {
			dir = filepath.Join(repoRoot, filepath.FromSlash(rel))
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" ||
				name == "dist" || name == "build" || name == "target" || name == "out" || name == "__pycache__" {
				continue
			}
			child := name
			if rel != "" {
				child = rel + "/" + name
			}
			visit(child)
			walk(child, depth+1)
		}
	}
	walk("", 1)
}

func readSingleTSConfig(repoRoot, relDir, fileName, scopeDir string, workspaces map[string]tsWorkspacePkg, depth int) (string, []tsPathRule) {
	if depth > 4 {
		return "", nil
	}
	fullPath := filepath.Join(repoRoot, filepath.FromSlash(relDir), filepath.FromSlash(fileName))
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return "", nil
	}
	clean := stripJSONCToValidJSON(string(raw))
	var cfg struct {
		Extends         json.RawMessage `json:"extends"`
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if err := json.Unmarshal([]byte(clean), &cfg); err != nil {
		return "", nil
	}

	ownBaseURL := strings.TrimPrefix(filepath.ToSlash(cfg.CompilerOptions.BaseURL), "./")
	resolveDir := relDir
	if ownBaseURL != "" && ownBaseURL != "." {
		resolveDir = path.Clean(path.Join(relDir, ownBaseURL))
	}

	// Deterministic longest-prefix-first ordering for child rules (child overrides parent!)
	keys := make([]string, 0, len(cfg.CompilerOptions.Paths))
	for k := range cfg.CompilerOptions.Paths {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	var rules []tsPathRule
	for _, k := range keys {
		vals := cfg.CompilerOptions.Paths[k]
		var prefix, suffix string
		if pre, suf, ok := strings.Cut(k, "*"); ok {
			prefix, suffix = pre, suf
		} else {
			prefix = k
		}
		targets := make([]string, 0, len(vals))
		for _, v := range vals {
			t := strings.TrimPrefix(filepath.ToSlash(v), "./")
			if suffix == "" {
				t = strings.TrimSuffix(t, "*")
			}
			targets = append(targets, t)
		}
		rules = append(rules, tsPathRule{prefix: prefix, suffix: suffix, scopeDir: scopeDir, resolveDir: resolveDir, targets: targets})
	}

	var parentBase string
	var extList []string
	if len(cfg.Extends) > 0 {
		var single string
		if json.Unmarshal(cfg.Extends, &single) == nil && strings.TrimSpace(single) != "" {
			extList = []string{strings.TrimSpace(single)}
		} else {
			var multi []string
			if json.Unmarshal(cfg.Extends, &multi) == nil {
				// TS 5.0+ array extends: later entries override earlier ones, so walk right-to-left!
				for i := len(multi) - 1; i >= 0; i-- {
					if s := strings.TrimSpace(multi[i]); s != "" {
						extList = append(extList, s)
					}
				}
			}
		}
	}
	for _, ext := range extList {
		extDir, extFile, ok := resolveTSConfigExtends(relDir, ext, workspaces)
		if !ok {
			continue
		}
		pBase, pRules := readSingleTSConfig(repoRoot, extDir, extFile, scopeDir, workspaces, depth+1)
		if parentBase == "" {
			parentBase = pBase
		}
		// Keep parent rules' own resolveDir (relative to defining parent tsconfig!), ONLY scoping to scopeDir!
		rules = append(rules, pRules...)
	}

	baseURL := ownBaseURL
	if baseURL == "" {
		baseURL = parentBase
	}
	return baseURL, rules
}

func resolveTSConfigExtends(relDir, ext string, workspaces map[string]tsWorkspacePkg) (extDir, extFile string, ok bool) {
	ext = strings.TrimSpace(ext)
	if ext == "" {
		return "", "", false
	}
	if strings.HasPrefix(ext, "./") || strings.HasPrefix(ext, "../") {
		if !strings.HasSuffix(ext, ".json") {
			ext += ".json"
		}
		extRel := path.Clean(path.Join(relDir, filepath.ToSlash(ext)))
		if strings.HasPrefix(extRel, "..") {
			return "", "", false
		}
		d := path.Dir(extRel)
		if d == "." {
			d = ""
		}
		return d, path.Base(extRel), true
	}
	// Workspace package extends (e.g. `@acme/tsconfig/nextjs.json` or `@acme/tsconfig/base`)
	for pkgName, ws := range workspaces {
		if ext == pkgName {
			return ws.dir, "tsconfig.json", true
		}
		if sub, match := strings.CutPrefix(ext, pkgName+"/"); match && sub != "" {
			if !strings.HasSuffix(sub, ".json") {
				sub += ".json"
			}
			extRel := path.Clean(path.Join(ws.dir, filepath.ToSlash(sub)))
			if strings.HasPrefix(extRel, "..") {
				return "", "", false
			}
			d := path.Dir(extRel)
			if d == "." {
				d = ""
			}
			return d, path.Base(extRel), true
		}
	}
	return "", "", false
}

// discoverPythonSourceRoots finds Python import source roots from pyproject.toml and __init__.py layouts.
func discoverPythonSourceRoots(repoRoot string, byFile map[string]uint32) []string {
	seen := map[string]bool{"": true, "src/": true}
	roots := []string{"", "src/"}
	addRoot := func(dir string) {
		dir = strings.Trim(filepath.ToSlash(strings.TrimSpace(dir)), "/")
		if dir == "" || dir == "." {
			return
		}
		pref := dir + "/"
		if !seen[pref] && len(roots) < 24 {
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
					m := strings.Trim(filepath.ToSlash(strings.TrimSpace(mem)), "/")
					if m == "" || strings.HasPrefix(m, "!") {
						continue
					}
					if strings.ContainsAny(m, "*?[") {
						if matches, err := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(m))); err == nil {
							for _, match := range matches {
								if rel, rErr := filepath.Rel(repoRoot, match); rErr == nil && filepath.IsLocal(rel) {
									relSlash := filepath.ToSlash(rel)
									addRoot(relSlash)
									addRoot(path.Join(relSlash, "src"))
								}
							}
						}
					} else {
						addRoot(m)
						addRoot(path.Join(m, "src"))
					}
				}
			}
		}
	}
	// Auto-discover parent dirs of top-level Python packages containing __init__.py (e.g. backend/app/__init__.py -> backend/)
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
			// Only add parent if parent itself is NOT a Python package (i.e. it's a source root like backend/ or packages/api/src)
			if _, parentIsPkg := byFile[path.Join(parent, "__init__.py")]; !parentIsPkg {
				addRoot(parent)
			}
		}
	}
	return roots
}

// discoverJSWorkspaces resolves monorepo workspace package names (`@acme/auth` -> `packages/auth`)
// from root package.json `workspaces`, pnpm-workspace.yaml, and standard workspace directories.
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
		pat = strings.Trim(filepath.ToSlash(strings.TrimSpace(pat)), "/")
		if pat == "" || strings.HasPrefix(pat, "!") {
			continue
		}
		pat = strings.TrimSuffix(pat, "/**")
		matches, _ := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(pat)))
		for _, m := range matches {
			rel, err := filepath.Rel(repoRoot, m)
			if err != nil || !filepath.IsLocal(rel) {
				continue
			}
			relSlash := filepath.ToSlash(rel)
			if seenDir[relSlash] {
				continue
			}
			seenDir[relSlash] = true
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
			for _, cond := range []string{"import", "types", "default", "node", "require", "browser"} {
				if sub, ok := x[cond]; ok {
					if t := pickTarget(sub); t != "" {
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
		hasSubpaths := false
		for k := range e {
			if strings.HasPrefix(k, ".") {
				hasSubpaths = true
				break
			}
		}
		if hasSubpaths {
			for k, v := range e {
				if t := pickTarget(v); t != "" {
					out[k] = t
				}
			}
		} else if t := pickTarget(e); t != "" {
			out["."] = t
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stripYAMLInlineComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

// stripJSONCToValidJSON removes UTF-8 BOM, // and /* */ comments, AND trailing commas before } or ]!
func stripJSONCToValidJSON(s string) string {
	s = strings.TrimPrefix(s, "\xef\xbb\xbf")
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	for i := 0; i < len(s); i++ {
		if inStr {
			b.WriteByte(s[i])
			if s[i] == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if s[i] == '"' {
				inStr = false
			}
			continue
		}
		if s[i] == '"' {
			inStr = true
			b.WriteByte(s[i])
			continue
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	noComments := b.String()

	// Second pass: strip trailing commas `,` followed only by whitespace and `}` or `]` (outside strings).
	var out strings.Builder
	out.Grow(len(noComments))
	inStr = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inStr {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(noComments) {
				i++
				out.WriteByte(noComments[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

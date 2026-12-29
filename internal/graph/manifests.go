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

	"github.com/seaG7/Loup/internal/config"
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
		// Parse local `replace old/mod => ./local/path` directives so local monorepo replaces resolve cleanly!
		if mf, pErr := modfile.ParseLax(p, raw, nil); pErr == nil && mf != nil {
			for _, rep := range mf.Replace {
				if rep == nil || rep.New.Version != "" || rep.Old.Path == "" || rep.New.Path == "" {
					continue
				}
				targetDir := path.Clean(path.Join(dir, filepath.ToSlash(rep.New.Path)))
				if !strings.HasPrefix(targetDir, "..") {
					if targetDir == "." {
						targetDir = ""
					}
					out = append(out, goModuleEntry{modPath: rep.Old.Path, dir: targetDir})
				}
			}
		}
	}
	addMod("")
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "go.work")); err == nil {
		if wf, err := modfile.ParseWork("go.work", raw, nil); err == nil {
			for _, u := range wf.Use {
				addMod(u.Path)
			}
			for _, rep := range wf.Replace {
				if rep == nil || rep.New.Version != "" || rep.Old.Path == "" || rep.New.Path == "" {
					continue
				}
				targetDir := path.Clean(filepath.ToSlash(rep.New.Path))
				if !strings.HasPrefix(targetDir, "..") {
					if targetDir == "." {
						targetDir = ""
					}
					out = append(out, goModuleEntry{modPath: rep.Old.Path, dir: targetDir})
				}
			}
		}
	}
	// Also discover nested go.mod modules up to depth 6 (monorepo services/packages without go.work)!
	walkManifestDirs(repoRoot, 6, func(relDir string) {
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

func readTSConfigPaths(repoRoot string, workspaces map[string]tsWorkspacePkg) (string, map[string]string, []tsPathRule) {
	visited := make(map[string]bool)
	subBaseURLs := make(map[string]string)
	baseURL, rules := readSingleTSConfig(repoRoot, "", "tsconfig.json", "", workspaces, visited, subBaseURLs, 0)
	for _, fallbackName := range []string{"tsconfig.base.json", "tsconfig.src.json", "jsconfig.json"} {
		if baseURL == "" || len(rules) == 0 {
			if b2, r2 := readSingleTSConfig(repoRoot, "", fallbackName, "", workspaces, visited, subBaseURLs, 0); b2 != "" || len(r2) > 0 {
				if baseURL == "" {
					baseURL = b2
				}
				rules = append(rules, r2...)
			}
		}
	}
	// Also parse Node.js/TS `package.json` `"imports"` (`#...` subpath imports) at root and workspace packages!
	rules = append(rules, readPackageJSONImportRules(repoRoot, "")...)
	// Also discover nested tsconfig*/jsconfig.json & package.json `"imports"` up to depth 6 across monorepo packages!
	walkManifestDirs(repoRoot, 6, func(relDir string) {
		if relDir == "" {
			return
		}
		for _, name := range []string{"tsconfig.json", "tsconfig.app.json", "tsconfig.src.json", "tsconfig.base.json", "jsconfig.json"} {
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(relDir), name)); err == nil {
				subBase, subRules := readSingleTSConfig(repoRoot, relDir, name, relDir, workspaces, visited, subBaseURLs, 0)
				if subBase != "" && subBaseURLs[relDir] == "" {
					subBaseURLs[relDir] = path.Clean(path.Join(relDir, subBase))
				}
				rules = append(rules, subRules...)
			}
		}
		if pkgRules := readPackageJSONImportRules(repoRoot, relDir); len(pkgRules) > 0 {
			rules = append(rules, pkgRules...)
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
	return baseURL, subBaseURLs, rules
}

// walkManifestDirs traverses repository directories using bounded BFS (maxDirs = 512) so an early
// deep alphabetical subtree cannot starve sibling monorepo workspace roots (`packages/`, `services/`).
func walkManifestDirs(repoRoot string, maxDepth int, visit func(relDir string)) {
	type item struct {
		rel   string
		depth int
	}
	queue := []item{{rel: "", depth: 0}}
	visited := 0
	const maxDirs = 512
	for len(queue) > 0 && visited < maxDirs {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		dir := repoRoot
		if cur.rel != "" {
			dir = filepath.Join(repoRoot, filepath.FromSlash(cur.rel))
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if config.IsEngineCacheDirName(name) || isManifestNoiseDir(name, cur.depth+1) {
				continue
			}
			child := name
			if cur.rel != "" {
				child = cur.rel + "/" + name
			}
			visited++
			visit(child)
			if visited >= maxDirs {
				return
			}
			queue = append(queue, item{rel: child, depth: cur.depth + 1})
		}
	}
}

func isManifestNoiseDir(name string, depth int) bool {
	switch strings.ToLower(name) {
	case "fixtures", "__tests__", "__mocks__", "testdata", "migrations", "styles", "public", "static":
		return true
	case "src":
		return depth >= 2
	case "app", "lib", "components", "docs", "test", "tests", "utils", "hooks", "pages", "assets", "resources":
		// Keep top-level workspace packages like `packages/components`, `packages/app`, `packages/utils` (depth <= 2),
		// skipping nested source subtrees (`apps/web/components`, `packages/foo/utils`) at depth >= 3!
		return depth >= 3
	}
	return false
}

func readSingleTSConfig(repoRoot, relDir, fileName, scopeDir string, workspaces map[string]tsWorkspacePkg, visited map[string]bool, subBaseURLs map[string]string, depth int) (string, []tsPathRule) {
	if depth > 4 {
		return "", nil
	}
	if relDir == "." {
		relDir = ""
	}
	if scopeDir == "." {
		scopeDir = ""
	}
	visitKey := path.Join(relDir, fileName) + "\x00" + scopeDir
	if visited != nil {
		if visited[visitKey] {
			return "", nil
		}
		visited[visitKey] = true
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
		References []struct {
			Path string `json:"path"`
		} `json:"references"`
	}
	if err := json.Unmarshal([]byte(clean), &cfg); err != nil {
		return "", nil
	}

	ownBaseURL := strings.TrimPrefix(filepath.ToSlash(cfg.CompilerOptions.BaseURL), "./")
	resolveDir := relDir
	if ownBaseURL != "" && ownBaseURL != "." {
		resolveDir = path.Clean(path.Join(relDir, ownBaseURL))
	} else if ownBaseURL == "." && resolveDir == "" {
		resolveDir = "."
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
		exact := false
		if pre, suf, ok := strings.Cut(k, "*"); ok {
			prefix, suffix = pre, suf
		} else {
			prefix = k
			exact = true
		}
		targets := make([]string, 0, len(vals))
		for _, v := range vals {
			t := strings.TrimPrefix(filepath.ToSlash(v), "./")
			if suffix == "" {
				t = strings.TrimSuffix(t, "*")
			}
			targets = append(targets, t)
		}
		rules = append(rules, tsPathRule{prefix: prefix, suffix: suffix, exact: exact, scopeDir: scopeDir, resolveDir: resolveDir, targets: targets})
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
		pBase, pRules := readSingleTSConfig(repoRoot, extDir, extFile, scopeDir, workspaces, visited, subBaseURLs, depth+1)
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
	// Follow TS project references (`"references": [{"path": "./packages/core"}]`) so referenced project paths resolve!
	if depth < 3 {
		for _, ref := range cfg.References {
			refPath := strings.TrimSpace(ref.Path)
			if refPath == "" {
				continue
			}
			refRel := path.Clean(path.Join(relDir, filepath.ToSlash(refPath)))
			if strings.HasPrefix(refRel, "..") {
				continue
			}
			refDir, refFile := refRel, "tsconfig.json"
			if strings.HasSuffix(strings.ToLower(refRel), ".json") {
				refDir = path.Dir(refRel)
				if refDir == "." {
					refDir = ""
				}
				refFile = path.Base(refRel)
			}
			if refDir == "." {
				refDir = ""
			}
			refBase, refRules := readSingleTSConfig(repoRoot, refDir, refFile, refDir, workspaces, visited, subBaseURLs, depth+1)
			if refBase != "" {
				if refDir == "" && baseURL == "" {
					baseURL = refBase
				} else if subBaseURLs != nil && refDir != "" && subBaseURLs[refDir] == "" {
					subBaseURLs[refDir] = path.Clean(path.Join(refDir, refBase))
				}
			}
			rules = append(rules, refRules...)
		}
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

// expandWorkspacePattern expands literal paths, single-level `*` globs, AND recursive `**` patterns
// (e.g. pnpm `packages/**`, uv workspaces) cleanly without missing nested packages.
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
		if !seen[pref] && len(roots) < 64 {
			seen[pref] = true
			roots = append(roots, pref)
		}
	}
	if repoRoot != "" {
		readPyProject := func(relDir string) {
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relDir), "pyproject.toml"))
			if err != nil {
				return
			}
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
			if toml.Unmarshal(raw, &py) != nil {
				return
			}
			joinDir := func(sub string) string {
				sub = strings.Trim(filepath.ToSlash(strings.TrimSpace(sub)), "/")
				if relDir == "" {
					return sub
				}
				if sub == "" || sub == "." {
					return relDir
				}
				return path.Join(relDir, sub)
			}
			for _, p := range py.Tool.Poetry.Packages {
				addRoot(joinDir(p.From))
			}
			for _, w := range py.Tool.Setuptools.Packages.Find.Where {
				addRoot(joinDir(w))
			}
			for _, pp := range py.Tool.Pytest.IniOptions.Pythonpath {
				addRoot(joinDir(pp))
			}
			for _, mem := range py.Tool.UV.Workspace.Members {
				for _, relSlash := range expandWorkspacePattern(repoRoot, joinDir(mem)) {
					addRoot(relSlash)
					addRoot(path.Join(relSlash, "src"))
				}
			}
			if relDir != "" {
				addRoot(relDir)
				addRoot(path.Join(relDir, "src"))
			}
		}
		readPyProject("")
		walkManifestDirs(repoRoot, 4, func(relDir string) {
			readPyProject(relDir)
		})
	}
	var pyFiles []string
	for fp := range byFile {
		if strings.HasSuffix(fp, ".py") {
			pyFiles = append(pyFiles, fp)
		}
	}
	slices.Sort(pyFiles)
	for _, fp := range pyFiles {
		base := path.Base(fp)
		pkgDir := path.Dir(fp)
		if base == "__init__.py" {
			parent := path.Dir(pkgDir)
			if parent != "." && parent != "" {
				if _, parentIsPkg := byFile[path.Join(parent, "__init__.py")]; !parentIsPkg {
					addRoot(parent)
				}
			}
		} else if strings.Contains(pkgDir, "/src/") {
			if idx := strings.Index(pkgDir, "/src/"); idx > 0 {
				addRoot(pkgDir[:idx+4])
			}
		}
	}
	return roots
}

// discoverJSWorkspaces resolves monorepo workspace package names (`@acme/auth` -> `packages/auth`)
// from root package.json `workspaces`, pnpm-workspace.yaml (including `packages/**`), and standard workspace directories.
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

func pickPackageJSONTarget(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(x)), "./")
	case map[string]any:
		for _, cond := range []string{"source", "import", "module", "default", "require", "node", "browser", "types"} {
			if val, ok := x[cond]; ok {
				if t := pickPackageJSONTarget(val); t != "" {
					return t
				}
			}
		}
	case []any:
		for _, item := range x {
			if t := pickPackageJSONTarget(item); t != "" {
				return t
			}
		}
	}
	return ""
}

// readPackageJSONImportRules parses Node.js/TS package.json `"imports"` (`#...` subpath imports)
// into scoped tsPathRule entries so `#internal/*` and `#config` resolve identically to tsconfig paths.
func readPackageJSONImportRules(repoRoot, relDir string) []tsPathRule {
	p := filepath.Join(repoRoot, filepath.FromSlash(relDir), "package.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var meta struct {
		Imports map[string]any `json:"imports"`
	}
	if json.Unmarshal(raw, &meta) != nil || len(meta.Imports) == 0 {
		return nil
	}
	keys := make([]string, 0, len(meta.Imports))
	for k := range meta.Imports {
		if strings.HasPrefix(k, "#") {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	resolveDir := relDir
	if resolveDir == "" {
		resolveDir = "."
	}
	var rules []tsPathRule
	for _, k := range keys {
		target := pickPackageJSONTarget(meta.Imports[k])
		if target == "" {
			continue
		}
		var prefix, suffix string
		exact := false
		if pre, suf, ok := strings.Cut(k, "*"); ok {
			prefix, suffix = pre, suf
		} else {
			prefix = k
			exact = true
		}
		if !exact && suffix == "" {
			target = strings.TrimSuffix(target, "*")
		}
		rules = append(rules, tsPathRule{
			prefix:     prefix,
			suffix:     suffix,
			exact:      exact,
			scopeDir:   relDir,
			resolveDir: resolveDir,
			targets:    []string{target},
		})
	}
	return rules
}

func parsePackageJSONExports(raw any) map[string]string {
	if raw == nil {
		return nil
	}
	out := make(map[string]string)
	pickTarget := pickPackageJSONTarget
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

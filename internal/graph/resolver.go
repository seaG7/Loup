package graph

import (
	"cmp"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

type goModuleEntry struct {
	modPath string
	dir     string // POSIX relative directory of go.mod ("" for repo root)
}

type tsPathRule struct {
	prefix     string
	suffix     string
	exact      bool   // true when pattern has no `*` wildcard (exact target match only)
	scopeDir   string // POSIX dir of files this tsconfig/package.json governs ("" for root)
	resolveDir string // POSIX dir relative to which targets resolve (defining tsconfig dir + baseUrl, "." for root anchor)
	targets    []string
}

type tsWorkspacePkg struct {
	dir     string            // POSIX relative package dir (e.g. "packages/auth")
	entry   string            // optional explicit main/module/exports["."] entry relative to dir
	exports map[string]string // optional package.json "exports" subpath map (e.g. "./auth" -> "src/auth.ts")
}

type langDirKey struct {
	family string
	dir    string
}

type langSuffixKey struct {
	family string
	suffix string
}

type langPkgSymKey struct {
	family string
	dirSuf string
	sym    string
}

type csNSKey struct {
	fromAsm string
	nsKey   string
}

// langFamily groups compatible languages so imports NEVER create false cross-language edges
// (e.g. Java `java.util.List` never resolves to `internal/util/list.go`!).
func langFamily(lang astcore.Language) string {
	switch lang {
	case astcore.LangTypeScript, astcore.LangTSX, astcore.LangJavaScript:
		return "js"
	case "c", "cpp", "objc":
		return "c"
	case "java", "kotlin", "scala":
		return "jvm"
	default:
		return strings.ToLower(string(lang))
	}
}

// depResolver resolves imports across ALL 202+ languages using language-partitioned indexes:
// 1. Language-specific manifest resolvers (Go go.mod/go.work/nested, TS tsconfig paths, Rust crate::/super::/Cargo.toml, Python src/ & relative)
// 2. A language-partitioned Repo Suffix-Trie / path-stem index (Java, Kotlin, C#, C/C++, PHP, Ruby, Swift, Dart, Elixir, Scala, Zig, 1C/BSL, etc.)
type depResolver struct {
	byFile          map[string]uint32
	pkgByLang       map[langDirKey][]uint32
	bySuffix        map[langSuffixKey][]uint32
	byDirSuf        map[langSuffixKey][]uint32
	byNamespace     map[langSuffixKey][]uint32 // Declared package/namespace (e.g. C# `namespace SampleGame.Core`)
	byPkgSym        map[langPkgSymKey][]uint32
	goModules       []goModuleEntry
	tsBaseURL       string
	tsSubBaseURLs   map[string]string // per-package tsconfig baseUrl (pkgDir -> resolved base dir)
	tsPaths         []tsPathRule
	tsWorkspaces    map[string]tsWorkspacePkg // npm workspace pkg name -> package dir/entry
	tsWorkspaceKeys []string                  // sorted longest-first for deterministic prefix resolution
	rustCrates      map[string]rustCrateEntry // crate_name -> {srcDir, libFile}
	pySourceRoots   []string                  // Python import roots from pyproject.toml & __init__.py layout
	domRes          *domainResolver           // Unity .asmdef reachability filter for C# imports
	fileByID        map[uint32]string         // fileNodeID -> POSIX path (for .asmdef filtering)
	csNSMu          sync.RWMutex
	csNSCache       map[csNSKey][]uint32 // memoized C# namespace resolution per (fromAsm, nsKey)
}

func newDepResolver(repoRoot string, files []*astcore.FileFacts, byFile map[string]uint32) *depResolver {
	return newDepResolverWithDom(repoRoot, files, byFile, nil)
}

func newDepResolverWithDom(repoRoot string, files []*astcore.FileFacts, byFile map[string]uint32, domRes *domainResolver) *depResolver {
	r := &depResolver{
		byFile:       byFile,
		fileByID:     make(map[uint32]string, len(byFile)),
		pkgByLang:    make(map[langDirKey][]uint32, len(files)),
		bySuffix:     make(map[langSuffixKey][]uint32, len(files)*4),
		byDirSuf:     make(map[langSuffixKey][]uint32, len(files)*2),
		byNamespace:  make(map[langSuffixKey][]uint32, len(files)),
		byPkgSym:     make(map[langPkgSymKey][]uint32, len(files)*2),
		tsWorkspaces: make(map[string]tsWorkspacePkg),
		rustCrates:   make(map[string]rustCrateEntry),
		domRes:       domRes,
		csNSCache:    make(map[csNSKey][]uint32),
	}
	for fp, id := range byFile {
		r.fileByID[id] = fp
	}

	var hasGo, hasJS, hasPy, hasRust bool
	for _, f := range files {
		if f == nil {
			continue
		}
		switch f.Lang {
		case astcore.LangGo:
			hasGo = true
		case astcore.LangTypeScript, astcore.LangTSX, astcore.LangJavaScript:
			hasJS = true
		case astcore.LangPython:
			hasPy = true
		case astcore.LangRust:
			hasRust = true
		}
		if astcore.IsTestFile(f.Path) {
			continue
		}
		id, ok := byFile[f.Path]
		if !ok {
			continue
		}
		r.indexFile(f, id)
	}

	// Zero-Waste Manifest Discovery: ONLY scan manifests for ecosystems actually present in the repository!
	if repoRoot != "" {
		if hasGo {
			r.goModules = discoverGoModules(repoRoot)
		}
		if hasJS {
			r.tsWorkspaces = discoverJSWorkspaces(repoRoot)
			for k := range r.tsWorkspaces {
				r.tsWorkspaceKeys = append(r.tsWorkspaceKeys, k)
			}
			slices.SortFunc(r.tsWorkspaceKeys, func(a, b string) int {
				if c := cmp.Compare(len(b), len(a)); c != 0 {
					return c
				}
				return cmp.Compare(a, b)
			})
			r.tsBaseURL, r.tsSubBaseURLs, r.tsPaths = readTSConfigPaths(repoRoot, r.tsWorkspaces)
		}
		if hasRust {
			r.rustCrates = discoverRustCrates(repoRoot)
		}
	}
	if hasPy {
		r.pySourceRoots = discoverPythonSourceRoots(repoRoot, byFile)
	}
	return r
}

func (r *depResolver) indexFile(f *astcore.FileFacts, id uint32) {
	if f == nil || astcore.IsTestFile(f.Path) {
		return
	}
	fam := langFamily(f.Lang)
	dir := path.Dir(f.Path)
	if dir == "." {
		dir = ""
	}
	r.pkgByLang[langDirKey{family: fam, dir: dir}] = append(r.pkgByLang[langDirKey{family: fam, dir: dir}], id)

	noExt := strings.TrimSuffix(f.Path, path.Ext(f.Path))
	indexPathSuffixes(r.bySuffix, fam, strings.ToLower(f.Path), id, 8)
	indexPathSuffixes(r.bySuffix, fam, strings.ToLower(noExt), id, 8)
	ns := strings.ToLower(strings.TrimSpace(f.Package))
	if ns == "" && fam == "c_sharp" && r.domRes != nil {
		ns = strings.ToLower(strings.TrimSpace(r.domRes.rootNamespaceForFile(f.Path)))
	}
	if ns != "" {
		k := langSuffixKey{family: fam, suffix: ns}
		if len(r.byNamespace[k]) < 256 {
			r.byNamespace[k] = append(r.byNamespace[k], id)
		}
	}
	if dir != "" {
		indexPathSuffixes(r.byDirSuf, fam, strings.ToLower(dir), id, 64)
		dirParts := strings.Split(strings.ToLower(dir), "/")
		maxSegs := min(len(dirParts), 4)
		for _, sym := range f.Symbols {
			if !sym.Exported || sym.Name == "" || sym.ParentSym != "" {
				continue
			}
			symLow := strings.ToLower(sym.Name)
			for segs := 1; segs <= maxSegs; segs++ {
				suf := strings.Join(dirParts[len(dirParts)-segs:], "/")
				pk := langPkgSymKey{family: fam, dirSuf: suf, sym: symLow}
				if len(r.byPkgSym[pk]) < 4 {
					r.byPkgSym[pk] = append(r.byPkgSym[pk], id)
				}
			}
		}
	}
}

// cloneWithOverlay creates a fast copy of depResolver sharing immutable disk-scanned manifests O(1),
// removing deletedIDs, and indexing any newly added/overridden FileFacts so CI overlays preserve
// exact tsconfig/workspace/Go/Python/Rust/JVM import resolution!
func (r *depResolver) cloneWithOverlay(newByFile map[string]uint32, overrides []*astcore.FileFacts, deletedIDs map[uint32]bool) *depResolver {
	if r == nil {
		return nil
	}
	filterIDs := func(ids []uint32) []uint32 {
		if len(deletedIDs) == 0 {
			return slices.Clone(ids)
		}
		var out []uint32
		for _, id := range ids {
			if !deletedIDs[id] {
				out = append(out, id)
			}
		}
		return out
	}
	cp := &depResolver{
		byFile:          newByFile,
		fileByID:        make(map[uint32]string, len(newByFile)),
		pkgByLang:       make(map[langDirKey][]uint32, len(r.pkgByLang)+len(overrides)),
		bySuffix:        make(map[langSuffixKey][]uint32, len(r.bySuffix)+len(overrides)*4),
		byDirSuf:        make(map[langSuffixKey][]uint32, len(r.byDirSuf)+len(overrides)*2),
		byNamespace:     make(map[langSuffixKey][]uint32, len(r.byNamespace)+len(overrides)),
		byPkgSym:        make(map[langPkgSymKey][]uint32, len(r.byPkgSym)+len(overrides)*2),
		goModules:       r.goModules,
		tsBaseURL:       r.tsBaseURL,
		tsSubBaseURLs:   r.tsSubBaseURLs,
		tsPaths:         r.tsPaths,
		tsWorkspaces:    r.tsWorkspaces,
		tsWorkspaceKeys: r.tsWorkspaceKeys,
		rustCrates:      r.rustCrates,
		pySourceRoots:   r.pySourceRoots,
		domRes:          r.domRes,
		csNSCache:       make(map[csNSKey][]uint32),
	}
	for fp, id := range newByFile {
		cp.fileByID[id] = fp
	}
	for k, v := range r.pkgByLang {
		if fv := filterIDs(v); len(fv) > 0 {
			cp.pkgByLang[k] = fv
		}
	}
	for k, v := range r.bySuffix {
		if fv := filterIDs(v); len(fv) > 0 {
			cp.bySuffix[k] = fv
		}
	}
	for k, v := range r.byDirSuf {
		if fv := filterIDs(v); len(fv) > 0 {
			cp.byDirSuf[k] = fv
		}
	}
	for k, v := range r.byNamespace {
		if fv := filterIDs(v); len(fv) > 0 {
			cp.byNamespace[k] = fv
		}
	}
	for k, v := range r.byPkgSym {
		if fv := filterIDs(v); len(fv) > 0 {
			cp.byPkgSym[k] = fv
		}
	}
	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		if id, ok := newByFile[hf.Path]; ok {
			if _, existedInBase := r.byFile[hf.Path]; !existedInBase {
				cp.indexFile(hf, id)
			}
		}
	}
	return cp
}

func indexPathSuffixes(m map[langSuffixKey][]uint32, fam, slashPath string, id uint32, maxCap int) {
	parts := strings.Split(slashPath, "/")
	maxSegs := min(len(parts), 5)
	for segs := 1; segs <= maxSegs; segs++ {
		suf := strings.Join(parts[len(parts)-segs:], "/")
		if suf == "" {
			continue
		}
		k := langSuffixKey{family: fam, suffix: suf}
		if len(m[k]) < maxCap {
			m[k] = append(m[k], id)
		}
	}
}

func (r *depResolver) resolve(fromFile string, lang astcore.Language, target string) ([]uint32, model.EdgeConfidence) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, model.ConfAST
	}

	switch lang {
	case astcore.LangGo:
		if ids, ok := r.resolveGo(target); ok {
			return ids, model.ConfExact
		}
		return nil, model.ConfAST

	case astcore.LangTypeScript, astcore.LangTSX, astcore.LangJavaScript:
		if ids, ok := r.resolveTSJS(fromFile, target); ok {
			return ids, model.ConfManifest
		}
		return nil, model.ConfAST

	case astcore.LangPython:
		if ids, ok := r.resolvePython(fromFile, target); ok {
			return ids, model.ConfManifest
		}
		return nil, model.ConfAST

	case astcore.LangRust:
		if ids, ok := r.resolveRust(fromFile, target); ok {
			return ids, model.ConfManifest
		}
		return nil, model.ConfAST

	case "uxml", "uss":
		if ids, ok := r.resolveUnityUI(fromFile, target); ok {
			return ids, model.ConfExact
		}
		return nil, model.ConfAST

	default:
		return r.resolveUniversal(fromFile, lang, target)
	}
}

func (r *depResolver) resolveUnityUI(fromFile, target string) ([]uint32, bool) {
	t := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(target), `\`, "/"), "/")
	if t == "" {
		return nil, false
	}
	if id, ok := r.byFile[t]; ok {
		return []uint32{id}, true
	}
	// Support nested Unity / mixed monorepo roots (`client/Assets/UI/Hud.uxml` referencing `project://database/Assets/...`)!
	for _, anchor := range []string{"/Assets/", "/Packages/"} {
		if idx := strings.Index(fromFile, anchor); idx > 0 {
			prefixed := fromFile[:idx+1] + t
			if id, ok := r.byFile[prefixed]; ok {
				return []uint32{id}, true
			}
		}
	}
	rel := path.Clean(path.Join(path.Dir(fromFile), t))
	if id, ok := r.byFile[rel]; ok {
		return []uint32{id}, true
	}
	return nil, false
}

func (r *depResolver) resolveGo(target string) ([]uint32, bool) {
	// goModules is sorted longest modPath first so nested go.mod modules take precedence over root!
	for _, m := range r.goModules {
		if target == m.modPath {
			if ids := r.pkgByLang[langDirKey{family: "go", dir: m.dir}]; len(ids) > 0 {
				return ids, true
			}
		} else if after, ok := strings.CutPrefix(target, m.modPath+"/"); ok {
			relDir := after
			if m.dir != "" {
				relDir = path.Join(m.dir, after)
			}
			if ids := r.pkgByLang[langDirKey{family: "go", dir: relDir}]; len(ids) > 0 {
				return ids, true
			}
		}
	}
	return nil, false
}

func (r *depResolver) resolveTSJS(fromFile, target string) ([]uint32, bool) {
	tryBase := func(base string) ([]uint32, bool) {
		base = path.Clean(strings.TrimPrefix(base, "./"))
		expandTSBase := func(b string) []string {
			cands := []string{b}
			if trimmed, ok := strings.CutSuffix(b, ".d.ts"); ok {
				cands = append(cands, trimmed+".ts", trimmed+".tsx")
			} else if trimmed, ok := strings.CutSuffix(b, ".js"); ok {
				cands = append(cands, trimmed+".ts", trimmed+".tsx")
			} else if trimmed, ok := strings.CutSuffix(b, ".mjs"); ok {
				cands = append(cands, trimmed+".mts")
			} else if trimmed, ok := strings.CutSuffix(b, ".cjs"); ok {
				cands = append(cands, trimmed+".cts")
			}
			return cands
		}
		candidates := expandTSBase(base)
		// Workspace dist/build/lib -> src fallback (e.g. `"main": "./dist/index.js"` -> `src/index.ts`)
		for _, outSeg := range []string{"/dist/", "/build/", "/lib/"} {
			if idx := strings.Index("/"+base, outSeg); idx >= 0 {
				srcMapped := strings.TrimPrefix(strings.Replace("/"+base, outSeg, "/src/", 1), "/")
				candidates = append(candidates, expandTSBase(srcMapped)...)
				break
			}
		}
		for _, c := range candidates {
			for _, ext := range []string{"", ".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", ".cts", ".vue", ".svelte", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mts", "/index.mjs", "/index.cjs"} {
				if id, ok := r.byFile[c+ext]; ok {
					return []uint32{id}, true
				}
			}
		}
		return nil, false
	}

	if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
		return tryBase(path.Join(path.Dir(fromFile), target))
	}
	// Monorepo workspace packages (`@acme/auth`, `@acme/auth/tokens`): exact match first, then deterministic longest-prefix!
	if ws, exact := r.tsWorkspaces[target]; exact {
		if ws.entry != "" {
			if ids, found := tryBase(path.Join(ws.dir, ws.entry)); found {
				return ids, true
			}
		}
		for _, cand := range []string{"src/index", "index", "src/main", "lib/index"} {
			if ids, found := tryBase(path.Join(ws.dir, cand)); found {
				return ids, true
			}
		}
	}
	for _, pkgName := range r.tsWorkspaceKeys {
		ws := r.tsWorkspaces[pkgName]
		if sub, ok := strings.CutPrefix(target, pkgName+"/"); ok && sub != "" {
			if expTarget, ok := ws.exports["./"+sub]; ok && expTarget != "" {
				if ids, found := tryBase(path.Join(ws.dir, expTarget)); found {
					return ids, true
				}
			}
			// Deterministic sorted wildcard exports iteration (never random Go map order!)
			if len(ws.exports) > 0 {
				expKeys := make([]string, 0, len(ws.exports))
				for k := range ws.exports {
					if strings.ContainsRune(k, '*') {
						expKeys = append(expKeys, k)
					}
				}
				slices.SortFunc(expKeys, func(a, b string) int {
					if c := cmp.Compare(len(b), len(a)); c != 0 {
						return c
					}
					return cmp.Compare(a, b)
				})
				for _, expKey := range expKeys {
					expVal := ws.exports[expKey]
					if pre, suf, hasWild := strings.Cut(expKey, "*"); hasWild {
						subKey := "./" + sub
						if strings.HasPrefix(subKey, pre) && strings.HasSuffix(subKey, suf) {
							mid := strings.TrimSuffix(strings.TrimPrefix(subKey, pre), suf)
							mapped := strings.Replace(expVal, "*", mid, 1)
							if ids, found := tryBase(path.Join(ws.dir, mapped)); found {
								return ids, true
							}
						}
					}
				}
			}
			for _, cand := range []string{path.Join(ws.dir, "src", sub), path.Join(ws.dir, sub)} {
				if ids, found := tryBase(cand); found {
					return ids, true
				}
			}
		}
	}
	// tsconfig paths (supports root, extends, per-app/package tsconfigs, and mid-path wildcards like `@app/*/utils`!)
	for _, rule := range r.tsPaths {
		if rule.scopeDir != "" && !strings.HasPrefix(fromFile, rule.scopeDir+"/") {
			continue
		}
		var after string
		if rule.exact {
			if target != rule.prefix {
				continue
			}
		} else {
			var ok bool
			after, ok = strings.CutPrefix(target, rule.prefix)
			if !ok {
				continue
			}
			if rule.suffix != "" {
				mid, sOk := strings.CutSuffix(after, rule.suffix)
				if !sOk {
					continue
				}
				after = mid
			}
		}
		for _, mapped := range rule.targets {
			var cand string
			if rule.exact {
				cand = mapped
			} else if strings.ContainsRune(mapped, '*') {
				cand = strings.Replace(mapped, "*", after, 1)
			} else {
				cand = mapped + after
			}
			if rule.resolveDir == "." {
				cand = path.Clean(cand)
			} else if rule.resolveDir != "" {
				cand = path.Join(rule.resolveDir, cand)
			} else if r.tsBaseURL != "" && r.tsBaseURL != "." {
				cand = path.Join(r.tsBaseURL, cand)
			}
			if ids, found := tryBase(cand); found {
				return ids, true
			}
		}
	}
	if len(r.tsSubBaseURLs) > 0 {
		bestScope := ""
		bestBase := ""
		for scopeDir, subBase := range r.tsSubBaseURLs {
			if strings.HasPrefix(fromFile, scopeDir+"/") && len(scopeDir) > len(bestScope) {
				bestScope = scopeDir
				bestBase = subBase
			}
		}
		if bestBase != "" {
			if ids, found := tryBase(path.Join(bestBase, target)); found {
				return ids, true
			}
		}
	}
	if r.tsBaseURL != "" {
		if ids, found := tryBase(path.Join(r.tsBaseURL, target)); found {
			return ids, true
		}
	}
	return nil, false
}

func (r *depResolver) resolvePython(fromFile, target string) ([]uint32, bool) {
	// Strip inline `#` comments AND trailing `\` line continuations per line FIRST!
	var noComments strings.Builder
	for line := range strings.SplitSeq(target, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSuffix(strings.TrimRight(line, " \t\r"), `\`)
		noComments.WriteString(line)
		noComments.WriteByte(' ')
	}
	cleaned := strings.NewReplacer("(", " ", ")", " ", "\r", " ", "\t", " ").Replace(noComments.String())
	rawFields := strings.Fields(cleaned)
	if len(rawFields) == 0 {
		return nil, false
	}
	// Normalize valid Python syntax `from ..import foo` (no space between dots and `import`)!
	fields := make([]string, 0, len(rawFields)+1)
	for _, rf := range rawFields {
		if strings.HasPrefix(rf, ".") && strings.HasSuffix(rf, "import") && isAllDots(strings.TrimSuffix(rf, "import")) {
			fields = append(fields, strings.TrimSuffix(rf, "import"), "import")
		} else {
			fields = append(fields, rf)
		}
	}
	pyPkg := func(dir string) []uint32 {
		return r.pkgByLang[langDirKey{family: "python", dir: dir}]
	}

	// Extract `from <mod> import <names...>` parts cleanly
	importIdx := slices.Index(fields, "import")
	var importedNames []string
	if importIdx >= 0 && importIdx+1 < len(fields) {
		for i := importIdx + 1; i < len(fields); i++ {
			tok := strings.TrimRight(fields[i], ",")
			if tok == "" || tok == "*" {
				continue
			}
			if tok == "as" {
				i++ // skip alias identifier
				continue
			}
			importedNames = append(importedNames, tok)
		}
	}

	// Relative bare-dot imports: `from . import foo, bar` / `from .. import baz` / `from . import sub, Sym`
	if importIdx == 1 && isAllDots(fields[0]) && len(importedNames) > 0 {
		dir := stepUpDir(path.Dir(fromFile), len(fields[0])-1)
		var out []uint32
		unmatchedSym := false
		for _, name := range importedNames {
			cand := path.Clean(path.Join(dir, name))
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
			} else if id, ok := r.byFile[path.Join(cand, "__init__.py")]; ok {
				out = append(out, id)
			} else if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
			} else {
				unmatchedSym = true
			}
		}
		if len(out) == 0 || unmatchedSym {
			if id, ok := r.byFile[path.Clean(path.Join(dir, "__init__.py"))]; ok && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
		return out, len(out) > 0
	}

	modTokens := fields
	if importIdx > 0 {
		modTokens = fields[:importIdx]
	}

	var out []uint32
	for i := 0; i < len(modTokens); i++ {
		rawTok := modTokens[i]
		if rawTok == "as" {
			i++ // skip alias in `import a as x, b` instead of dropping `b`!
			continue
		}
		tok := strings.TrimRight(rawTok, ",")
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, ".") {
			dots := 0
			for dots < len(tok) && tok[dots] == '.' {
				dots++
			}
			dir := stepUpDir(path.Dir(fromFile), dots-1)
			rest := strings.ReplaceAll(tok[dots:], ".", "/")
			cand := path.Clean(path.Join(dir, rest))
			// Prefer exact submodule files (`from .sub import mod_b`) and mirror `__init__.py` precedence & `unmatchedSym`!
			if len(importedNames) > 0 && rest != "" {
				matchedSub := false
				unmatchedSym := false
				for _, nm := range importedNames {
					if id, ok := r.byFile[path.Join(cand, nm)+".py"]; ok {
						out = append(out, id)
						matchedSub = true
					} else if id, ok := r.byFile[path.Join(cand, nm, "__init__.py")]; ok {
						out = append(out, id)
						matchedSub = true
					} else {
						unmatchedSym = true
					}
				}
				if matchedSub {
					if unmatchedSym {
						if id, ok := r.byFile[path.Join(cand, "__init__.py")]; ok {
							out = append(out, id)
						}
					}
					continue
				}
			}
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
				continue
			}
			if len(importedNames) > 0 {
				if id, ok := r.byFile[path.Join(cand, "__init__.py")]; ok {
					out = append(out, id)
					continue
				}
			}
			if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
				continue
			}
			continue
		}
		clean := strings.ReplaceAll(tok, ".", "/")
		roots := r.pySourceRoots
		if len(roots) == 0 {
			roots = []string{"", "src/"}
		}
		for _, prefix := range roots {
			if len(importedNames) > 0 {
				matchedSub := false
				unmatchedSym := false
				for _, nm := range importedNames {
					if id, ok := r.byFile[prefix+clean+"/"+nm+".py"]; ok {
						out = append(out, id)
						matchedSub = true
					} else if id, ok := r.byFile[prefix+clean+"/"+nm+"/__init__.py"]; ok {
						out = append(out, id)
						matchedSub = true
					} else {
						unmatchedSym = true
					}
				}
				if matchedSub {
					// Handle mixed `from core import auth, TokenVerifier`: also link `__init__.py` for re-exported symbols!
					if unmatchedSym {
						if id, ok := r.byFile[prefix+clean+"/__init__.py"]; ok {
							out = append(out, id)
						}
					}
					break
				}
			}
			if id, ok := r.byFile[prefix+clean+".py"]; ok {
				out = append(out, id)
				break
			}
			// Prefer package `__init__.py` for `from pkg import Sym` instead of linking every unrelated sibling file!
			if len(importedNames) > 0 {
				if id, ok := r.byFile[prefix+clean+"/__init__.py"]; ok {
					out = append(out, id)
					break
				}
			}
			if ids := pyPkg(prefix + clean); len(ids) > 0 {
				out = append(out, ids...)
				break
			}
		}
	}
	return out, len(out) > 0
}

func isAllDots(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			return false
		}
	}
	return true
}

func stepUpDir(dir string, levels int) string {
	for range levels {
		if dir == "." || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
	if dir == "." {
		return ""
	}
	return dir
}

package graph

import (
	"cmp"
	"path"
	"slices"
	"strings"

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
	scopeDir   string // POSIX dir of files this tsconfig governs ("" for root)
	resolveDir string // POSIX dir relative to which targets resolve (defining tsconfig dir + baseUrl)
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
	byFile     map[string]uint32
	pkgByLang  map[langDirKey][]uint32
	bySuffix   map[langSuffixKey][]uint32
	byDirSuf   map[langSuffixKey][]uint32
	goModules       []goModuleEntry
	tsBaseURL       string
	tsPaths         []tsPathRule
	tsWorkspaces    map[string]tsWorkspacePkg // npm workspace pkg name -> package dir/entry
	tsWorkspaceKeys []string                  // sorted longest-first for deterministic prefix resolution
	rustCrates      map[string]string         // crate_name -> src dir (POSIX)
}

func newDepResolver(repoRoot string, files []*astcore.FileFacts, byFile map[string]uint32) *depResolver {
	r := &depResolver{
		byFile:       byFile,
		pkgByLang:    make(map[langDirKey][]uint32, len(files)),
		bySuffix:     make(map[langSuffixKey][]uint32, len(files)*4),
		byDirSuf:     make(map[langSuffixKey][]uint32, len(files)*2),
		tsWorkspaces: make(map[string]tsWorkspacePkg),
		rustCrates:   make(map[string]string),
	}

	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		id, ok := byFile[f.Path]
		if !ok {
			continue
		}
		fam := langFamily(f.Lang)
		dir := path.Dir(f.Path)
		if dir == "." {
			dir = ""
		}
		r.pkgByLang[langDirKey{family: fam, dir: dir}] = append(r.pkgByLang[langDirKey{family: fam, dir: dir}], id)

		noExt := strings.TrimSuffix(f.Path, path.Ext(f.Path))
		indexPathSuffixes(r.bySuffix, fam, strings.ToLower(f.Path), id)
		indexPathSuffixes(r.bySuffix, fam, strings.ToLower(noExt), id)
		if dir != "" {
			indexPathSuffixes(r.byDirSuf, fam, strings.ToLower(dir), id)
		}
	}

	if repoRoot != "" {
		r.goModules = discoverGoModules(repoRoot)
		r.tsBaseURL, r.tsPaths = readTSConfigPaths(repoRoot)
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
		r.rustCrates = discoverRustCrates(repoRoot)
	}
	return r
}

func indexPathSuffixes(m map[langSuffixKey][]uint32, fam, slashPath string, id uint32) {
	parts := strings.Split(slashPath, "/")
	maxSegs := min(len(parts), 5)
	for segs := 1; segs <= maxSegs; segs++ {
		suf := strings.Join(parts[len(parts)-segs:], "/")
		if suf == "" {
			continue
		}
		k := langSuffixKey{family: fam, suffix: suf}
		if len(m[k]) < 8 {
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

	default:
		return r.resolveUniversal(fromFile, lang, target)
	}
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
		candidates := []string{base}
		if trimmed, ok := strings.CutSuffix(base, ".js"); ok {
			candidates = append(candidates, trimmed+".ts", trimmed+".tsx")
		} else if trimmed, ok := strings.CutSuffix(base, ".mjs"); ok {
			candidates = append(candidates, trimmed+".mts")
		} else if trimmed, ok := strings.CutSuffix(base, ".cjs"); ok {
			candidates = append(candidates, trimmed+".cts")
		}
		for _, c := range candidates {
			for _, ext := range []string{"", ".ts", ".tsx", ".js", ".jsx", ".mts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"} {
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
			for expKey, expVal := range ws.exports {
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
		after, ok := strings.CutPrefix(target, rule.prefix)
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
		for _, mapped := range rule.targets {
			var cand string
			if strings.ContainsRune(mapped, '*') {
				cand = strings.Replace(mapped, "*", after, 1)
			} else {
				cand = mapped + after
			}
			if rule.resolveDir != "" {
				cand = path.Join(rule.resolveDir, cand)
			} else if r.tsBaseURL != "" && r.tsBaseURL != "." {
				cand = path.Join(r.tsBaseURL, cand)
			}
			if ids, found := tryBase(cand); found {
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
	// Strip inline `#` comments per line FIRST so `# import x` never hijacks `importIdx`!
	var noComments strings.Builder
	for line := range strings.SplitSeq(target, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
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

	// Relative bare-dot imports: `from . import foo, bar` / `from .. import baz` / `from . import CONST`
	if importIdx == 1 && isAllDots(fields[0]) && len(importedNames) > 0 {
		dir := stepUpDir(path.Dir(fromFile), len(fields[0])-1)
		var out []uint32
		for _, name := range importedNames {
			cand := path.Clean(path.Join(dir, name))
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
			} else if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
			}
		}
		if len(out) == 0 {
			if id, ok := r.byFile[path.Clean(path.Join(dir, "__init__.py"))]; ok {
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
			// Prefer exact submodule files (`from .sub import mod_b` -> `<dir>/sub/mod_b.py`) before whole package!
			if len(importedNames) > 0 && rest != "" {
				matchedSub := false
				for _, nm := range importedNames {
					if id, ok := r.byFile[path.Join(cand, nm)+".py"]; ok {
						out = append(out, id)
						matchedSub = true
					}
				}
				if matchedSub {
					continue
				}
			}
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
				continue
			}
			if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
				continue
			}
			continue
		}
		clean := strings.ReplaceAll(tok, ".", "/")
		for _, prefix := range []string{"", "src/"} {
			if len(importedNames) > 0 {
				matchedSub := false
				for _, nm := range importedNames {
					if id, ok := r.byFile[prefix+clean+"/"+nm+".py"]; ok {
						out = append(out, id)
						matchedSub = true
					}
				}
				if matchedSub {
					break
				}
			}
			if id, ok := r.byFile[prefix+clean+".py"]; ok {
				out = append(out, id)
				break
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

func (r *depResolver) resolveRust(fromFile, target string) ([]uint32, bool) {
	clean := target
	if idx := strings.IndexByte(clean, '{'); idx > 0 {
		clean = strings.TrimSuffix(strings.TrimSpace(clean[:idx]), "::")
	}
	clean = strings.TrimSuffix(clean, "::*")
	if before, _, ok := strings.Cut(clean, " as "); ok {
		clean = strings.TrimSpace(before)
	}
	segs := strings.Split(clean, "::")
	if len(segs) == 0 {
		return nil, false
	}

	tryRustPaths := func(baseDir string, modSegs []string) ([]uint32, bool) {
		for n := len(modSegs); n >= 1; n-- {
			rel := path.Join(append([]string{baseDir}, modSegs[:n]...)...)
			rel = path.Clean(rel)
			for _, cand := range []string{rel + ".rs", rel + "/mod.rs", rel + "/lib.rs"} {
				if id, ok := r.byFile[cand]; ok {
					return []uint32{id}, true
				}
			}
		}
		return nil, false
	}

	switch segs[0] {
	case "crate":
		srcRoot := findNearestRustSrcDir(fromFile)
		return tryRustPaths(srcRoot, segs[1:])
	case "self":
		return tryRustPaths(path.Dir(fromFile), segs[1:])
	case "super":
		// Count chained `super::super::...`:
		// For `src/billing/charge.rs`, the parent module IS `src/billing` (0 extra dir hops for first `super`);
		// for `src/billing/mod.rs` (or `lib.rs`/`main.rs`), the parent module is `src` (1 extra dir hop for first `super`)!
		baseName := path.Base(fromFile)
		dir := path.Dir(fromFile)
		superCount := 0
		for superCount < len(segs) && segs[superCount] == "super" {
			superCount++
		}
		hops := superCount - 1
		if baseName == "mod.rs" || baseName == "lib.rs" || baseName == "main.rs" {
			hops = superCount
		}
		for range hops {
			dir = path.Dir(dir)
		}
		return tryRustPaths(dir, segs[superCount:])
	default:
		if crateSrc, ok := r.rustCrates[segs[0]]; ok {
			if len(segs) == 1 {
				if id, ok := r.byFile[path.Join(crateSrc, "lib.rs")]; ok {
					return []uint32{id}, true
				}
			}
			return tryRustPaths(crateSrc, segs[1:])
		}
	}
	return nil, false
}

// resolveUniversal resolves imports strictly within the SAME language family using relative paths + Repo Suffix-Trie!
func (r *depResolver) resolveUniversal(fromFile string, lang astcore.Language, target string) ([]uint32, model.EdgeConfidence) {
	fam := langFamily(lang)
	norm := strings.ReplaceAll(target, `\`, "/")
	if strings.HasPrefix(norm, "./") || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/") {
		rel := path.Clean(path.Join(path.Dir(fromFile), norm))
		if id, ok := r.byFile[rel]; ok {
			return []uint32{id}, model.ConfAST
		}
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: strings.ToLower(rel)}]; len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
	}

	slash := strings.ReplaceAll(norm, "::", "/")
	if !hasFileExtension(slash) {
		slash = strings.ReplaceAll(slash, ".", "/")
	}
	slash = strings.Trim(strings.ToLower(slash), "/")
	if slash == "" {
		return nil, model.ConfAST
	}

	// Only match full or >=2-segment suffixes within the SAME language family!
	parts := strings.Split(slash, "/")
	for start := 0; start < len(parts); start++ {
		sub := strings.Join(parts[start:], "/")
		if len(parts)-start < 2 && !hasFileExtension(sub) {
			continue
		}
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: sub}]; len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
		if ids := r.byDirSuf[langSuffixKey{family: fam, suffix: sub}]; len(ids) > 0 && len(ids) <= 6 {
			return ids, model.ConfAST
		}
	}
	if len(parts) >= 3 {
		parent := strings.Join(parts[:len(parts)-1], "/")
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: parent}]; len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
	}
	return nil, model.ConfAST
}

func hasFileExtension(s string) bool {
	ext := path.Ext(s)
	if ext == "" || len(ext) > 6 {
		return false
	}
	switch strings.ToLower(ext) {
	case ".h", ".hpp", ".hh", ".c", ".cc", ".cpp", ".cs", ".java", ".kt", ".py", ".rb", ".php",
		".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".swift", ".dart", ".ex", ".exs", ".zig", ".lua", ".proto", ".bsl":
		return true
	}
	return false
}

func findNearestRustSrcDir(relFile string) string {
	parts := strings.Split(relFile, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "src" {
			return strings.Join(parts[:i+1], "/")
		}
	}
	return "src"
}

// HistoricalOverlayBuilder caches manifest/path resolution once so rule backtesting can
// evaluate historical commits against each commit's ACTUAL parsed imports (not HEAD's graph!).
type HistoricalOverlayBuilder struct {
	base     *Graph
	resolver *depResolver
}

// NewHistoricalOverlayBuilder prepares a reusable overlay builder from a base Graph.
func NewHistoricalOverlayBuilder(repoRoot string, base *Graph, parser astcore.Parser) *HistoricalOverlayBuilder {
	if base == nil {
		base = &Graph{
			SchemaVersion: model.CacheSchemaVersion,
			byCanonical:   make(map[string]uint32),
			byFile:        make(map[string]uint32),
		}
	}
	stubs := make([]*astcore.FileFacts, 0, len(base.byFile))
	for fp := range base.byFile {
		lang := astcore.LangGo
		if parser != nil {
			if l, ok := parser.Supports(fp); ok {
				lang = l
			}
		}
		stubs = append(stubs, &astcore.FileFacts{Path: fp, Lang: lang})
	}
	return &HistoricalOverlayBuilder{
		base:     base,
		resolver: newDepResolver(repoRoot, stubs, base.byFile),
	}
}

// Overlay returns a lightweight Graph copy where files in overrides replace their outgoing
// EdgeImports with imports resolved from each file's historical FileFacts.
func (hb *HistoricalOverlayBuilder) Overlay(overrides []*astcore.FileFacts) *Graph {
	return hb.OverlayWithDeletes(overrides, nil)
}

// OverlayWithDeletes replaces outgoing EdgeImports for overridden files AND strips outgoing
// EdgeImports for files deleted in the historical commit so HEAD edges never cause false hits.
func (hb *HistoricalOverlayBuilder) OverlayWithDeletes(overrides []*astcore.FileFacts, deletedPaths []string) *Graph {
	if hb == nil || hb.base == nil || (len(overrides) == 0 && len(deletedPaths) == 0) {
		if hb != nil {
			return hb.base
		}
		return nil
	}
	g := &Graph{
		SchemaVersion: hb.base.SchemaVersion,
		ModulePath:    hb.base.ModulePath,
		Nodes:         slices.Clone(hb.base.Nodes),
		byCanonical:   make(map[string]uint32, len(hb.base.byCanonical)+len(overrides)*2),
		byFile:        make(map[string]uint32, len(hb.base.byFile)+len(overrides)*2),
	}
	for k, v := range hb.base.byCanonical {
		g.byCanonical[k] = v
	}
	for k, v := range hb.base.byFile {
		g.byFile[k] = v
	}
	ensureFileNode := func(fp string) uint32 {
		if id, ok := g.byFile[fp]; ok {
			return id
		}
		id := g.addNode(model.Node{
			CanonicalID: "file:" + fp,
			Kind:        model.NodeFile,
			Name:        path.Base(fp),
			File:        fp,
			Domain:      InferDomain(fp),
		})
		g.byFile[fp] = id
		return id
	}

	overrideFrom := make(map[uint32]bool, len(overrides)+len(deletedPaths))
	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		overrideFrom[ensureFileNode(hf.Path)] = true
	}
	for _, dp := range deletedPaths {
		if id, ok := g.byFile[dp]; ok {
			overrideFrom[id] = true
		}
	}

	g.Edges = make([]model.Edge, 0, len(hb.base.Edges)+len(overrides)*4)
	seen := make(map[edgeKey]bool, len(hb.base.Edges))
	for _, e := range hb.base.Edges {
		if e.Kind == model.EdgeImports && overrideFrom[e.From] {
			continue
		}
		g.Edges = append(g.Edges, e)
		seen[edgeKey{from: e.From, to: e.To, kind: e.Kind}] = true
	}

	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		fromID := ensureFileNode(hf.Path)
		for _, imp := range hf.Imports {
			targets, conf := hb.resolver.resolve(hf.Path, hf.Lang, imp.Target)
			if len(targets) == 0 {
				if synth := hb.syntheticHistoricalTarget(hf.Path, hf.Lang, imp.Target); synth != "" {
					targets = []uint32{ensureFileNode(synth)}
					conf = model.ConfAST
				}
			}
			for _, toID := range targets {
				if toID == fromID {
					continue
				}
				ek := edgeKey{from: fromID, to: toID, kind: model.EdgeImports}
				if seen[ek] {
					continue
				}
				seen[ek] = true
				g.Edges = append(g.Edges, model.Edge{From: fromID, To: toID, Kind: model.EdgeImports, Confidence: conf})
			}
		}
	}
	g.buildCSR()
	return g
}

func (hb *HistoricalOverlayBuilder) syntheticHistoricalTarget(fromFile string, lang astcore.Language, target string) string {
	if target == "" {
		return ""
	}
	if lang == astcore.LangGo {
		for _, m := range hb.resolver.goModules {
			if after, ok := strings.CutPrefix(target, m.modPath+"/"); ok {
				relDir := after
				if m.dir != "" {
					relDir = path.Join(m.dir, after)
				}
				return path.Clean(relDir) + "/historical.go"
			}
		}
	}
	if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
		rel := path.Clean(path.Join(path.Dir(fromFile), target))
		if !strings.HasPrefix(rel, "..") && rel != "." {
			return rel
		}
	}
	return ""
}

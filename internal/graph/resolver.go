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

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

type goModuleEntry struct {
	modPath string
	dir     string // POSIX relative directory of go.mod ("" for repo root)
}

type tsPathRule struct {
	prefix  string
	targets []string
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
	goModules  []goModuleEntry
	tsBaseURL  string
	tsPaths    []tsPathRule
	rustCrates map[string]string // crate_name -> src dir (POSIX)
}

func newDepResolver(repoRoot string, files []*astcore.FileFacts, byFile map[string]uint32) *depResolver {
	r := &depResolver{
		byFile:     byFile,
		pkgByLang:  make(map[langDirKey][]uint32, len(files)),
		bySuffix:   make(map[langSuffixKey][]uint32, len(files)*4),
		byDirSuf:   make(map[langSuffixKey][]uint32, len(files)*2),
		rustCrates: make(map[string]string),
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
	for _, rule := range r.tsPaths {
		if after, ok := strings.CutPrefix(target, rule.prefix); ok {
			for _, mapped := range rule.targets {
				cand := mapped + after
				if r.tsBaseURL != "" && r.tsBaseURL != "." {
					cand = path.Join(r.tsBaseURL, cand)
				}
				if ids, found := tryBase(cand); found {
					return ids, true
				}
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
	fields := strings.Fields(target)
	if len(fields) == 0 {
		return nil, false
	}
	pyPkg := func(dir string) []uint32 {
		return r.pkgByLang[langDirKey{family: "python", dir: dir}]
	}

	if fields[0] == "." && len(fields) >= 3 && fields[1] == "import" {
		dir := path.Dir(fromFile)
		var out []uint32
		for _, tok := range fields[2:] {
			name := strings.TrimRight(tok, ",")
			if name == "" || name == "as" {
				break
			}
			cand := path.Clean(path.Join(dir, name))
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
			} else if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
			}
		}
		return out, len(out) > 0
	}

	var out []uint32
	for _, rawTok := range fields {
		if rawTok == "import" || rawTok == "as" {
			break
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
			dir := path.Dir(fromFile)
			for range dots - 1 {
				dir = path.Dir(dir)
			}
			rest := strings.ReplaceAll(tok[dots:], ".", "/")
			cand := path.Clean(path.Join(dir, rest))
			if id, ok := r.byFile[cand+".py"]; ok {
				out = append(out, id)
				continue
			}
			if ids := pyPkg(cand); len(ids) > 0 {
				out = append(out, ids...)
				continue
			}
		}
		clean := strings.ReplaceAll(tok, ".", "/")
		for _, prefix := range []string{"", "src/"} {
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
	// Also discover depth-1/2 nested go.mod modules without go.work!
	if entries, err := os.ReadDir(repoRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == "vendor" || e.Name() == "node_modules" {
				continue
			}
			addMod(e.Name())
			if subs, sErr := os.ReadDir(filepath.Join(repoRoot, e.Name())); sErr == nil {
				for _, se := range subs {
					if se.IsDir() && !strings.HasPrefix(se.Name(), ".") {
						addMod(e.Name() + "/" + se.Name())
					}
				}
			}
		}
	}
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
	readCrate := func(dir string) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(dir), "Cargo.toml"))
		if err != nil {
			return
		}
		var cargo struct {
			Package struct {
				Name string `toml:"name"`
			} `toml:"package"`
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
			if dir != "" {
				srcDir = path.Join(dir, "src")
			}
			crates[name] = srcDir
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

func readTSConfigPaths(repoRoot string) (string, []tsPathRule) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "tsconfig.json"))
	if err != nil {
		return "", nil
	}
	clean := stripJSONCToValidJSON(string(raw))
	var cfg struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if err := json.Unmarshal([]byte(clean), &cfg); err != nil {
		return "", nil
	}
	var rules []tsPathRule
	for k, vals := range cfg.CompilerOptions.Paths {
		prefix := strings.TrimSuffix(k, "*")
		targets := make([]string, 0, len(vals))
		for _, v := range vals {
			targets = append(targets, strings.TrimSuffix(strings.TrimPrefix(v, "./"), "*"))
		}
		rules = append(rules, tsPathRule{prefix: prefix, targets: targets})
	}
	baseURL := strings.TrimPrefix(filepath.ToSlash(cfg.CompilerOptions.BaseURL), "./")
	return baseURL, rules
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

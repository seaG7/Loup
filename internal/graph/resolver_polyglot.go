package graph

import (
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// resolveRust resolves Rust `use` and `mod` imports, including braced groups (`use crate::{auth, billing::Invoice}`),
// chained `super::super::...`, and Cargo workspace crate names.
func (r *depResolver) resolveRust(fromFile, target string) ([]uint32, bool) {
	expanded := expandRustBracedUse(target)
	var out []uint32
	for _, item := range expanded {
		if ids, ok := r.resolveRustSingle(fromFile, item); ok {
			out = append(out, ids...)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, true
}

func expandRustBracedUse(target string) []string {
	idx := strings.IndexByte(target, '{')
	if idx < 0 {
		return []string{target}
	}
	end := strings.LastIndexByte(target, '}')
	if end <= idx {
		return []string{strings.TrimSuffix(strings.TrimSpace(target[:idx]), "::")}
	}
	prefix := strings.TrimSuffix(strings.TrimSpace(target[:idx]), "::")
	inner := target[idx+1 : end]
	var out []string
	depth := 0
	start := 0
	for i := 0; i <= len(inner); i++ {
		if i < len(inner) {
			if inner[i] == '{' {
				depth++
				continue
			} else if inner[i] == '}' && depth > 0 {
				depth--
				continue
			} else if inner[i] != ',' || depth > 0 {
				continue
			}
		}
		part := strings.TrimSpace(inner[start:i])
		start = i + 1
		if part == "" || part == "self" {
			if prefix != "" {
				out = append(out, prefix)
			}
			continue
		}
		if strings.ContainsRune(part, '{') {
			for _, sub := range expandRustBracedUse(part) {
				if prefix != "" {
					out = append(out, prefix+"::"+sub)
				} else {
					out = append(out, sub)
				}
			}
			continue
		}
		if prefix != "" {
			out = append(out, prefix+"::"+part)
		} else {
			out = append(out, part)
		}
	}
	if len(out) == 0 && prefix != "" {
		return []string{prefix}
	}
	return out
}

func (r *depResolver) resolveRustSingle(fromFile, target string) ([]uint32, bool) {
	clean := strings.TrimSpace(target)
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
	case "mod":
		if len(segs) >= 2 {
			modName := segs[1]
			baseDir := path.Dir(fromFile)
			baseFile := path.Base(fromFile)
			if baseFile != "lib.rs" && baseFile != "main.rs" && baseFile != "mod.rs" {
				stem := strings.TrimSuffix(baseFile, ".rs")
				if ids, ok := tryRustPaths(path.Join(baseDir, stem), []string{modName}); ok {
					return ids, true
				}
			}
			return tryRustPaths(baseDir, []string{modName})
		}
		return nil, false
	case "crate":
		srcRoot := findNearestRustSrcDir(fromFile)
		return tryRustPaths(srcRoot, segs[1:])
	case "self":
		return tryRustPaths(path.Dir(fromFile), segs[1:])
	case "super":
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

// resolveUniversal resolves imports strictly within the SAME language family using relative paths,
// PHP PSR-4 composer.json mappings, Java/Kotlin wildcard packages, and the Repo Suffix-Trie!
func (r *depResolver) resolveUniversal(fromFile string, lang astcore.Language, target string) ([]uint32, model.EdgeConfidence) {
	fam := langFamily(lang)
	norm := strings.ReplaceAll(strings.TrimSpace(target), `\`, "/")

	// PHP PSR-4 namespace resolution (`App\Services\Billing` -> `src/Services/Billing.php`)
	if fam == "php" && len(r.phpPSR4) > 0 {
		lowNorm := strings.ToLower(strings.TrimPrefix(norm, "/"))
		for _, p4 := range r.phpPSR4 {
			if rest, ok := strings.CutPrefix(lowNorm, p4.prefix); ok && rest != "" {
				cand := path.Join(p4.dir, rest) + ".php"
				if ids := r.bySuffix[langSuffixKey{family: fam, suffix: strings.ToLower(cand)}]; len(ids) > 0 && len(ids) <= 4 {
					return ids, model.ConfAST
				}
			}
		}
	}

	if strings.HasPrefix(norm, "./") || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/") {
		rel := path.Clean(path.Join(path.Dir(fromFile), norm))
		if id, ok := r.byFile[rel]; ok {
			return []uint32{id}, model.ConfAST
		}
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: strings.ToLower(rel)}]; len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
	}

	// Handle Java/Kotlin wildcard imports (`com.acme.auth.*` -> match `byDirSuf`)
	isWildcardPkg := strings.HasSuffix(norm, ".*") || strings.HasSuffix(norm, "/*")
	if isWildcardPkg {
		norm = strings.TrimSuffix(strings.TrimSuffix(norm, ".*"), "/*")
	}

	slash := strings.ReplaceAll(norm, "::", "/")
	if !hasFileExtension(slash) {
		slash = strings.ReplaceAll(slash, ".", "/")
	}
	slash = strings.Trim(strings.ToLower(slash), "/")
	if slash == "" {
		return nil, model.ConfAST
	}

	parts := strings.Split(slash, "/")
	if isWildcardPkg {
		for start := 0; start < len(parts); start++ {
			sub := strings.Join(parts[start:], "/")
			if len(parts)-start < 2 {
				continue
			}
			if ids := r.byDirSuf[langSuffixKey{family: fam, suffix: sub}]; len(ids) > 0 && len(ids) <= 64 {
				return ids, model.ConfAST
			}
		}
		return nil, model.ConfAST
	}

	// Exact (family, pkgDirSuffix, symbolName) match for Java/C#/Kotlin packages of ANY size (>6 files!)
	if len(parts) >= 2 && !hasFileExtension(slash) {
		symLow := parts[len(parts)-1]
		pkgParts := parts[:len(parts)-1]
		for start := 0; start < len(pkgParts); start++ {
			dirSuf := strings.Join(pkgParts[start:], "/")
			if ids := r.byPkgSym[langPkgSymKey{family: fam, dirSuf: dirSuf, sym: symLow}]; len(ids) > 0 && len(ids) <= 4 {
				return ids, model.ConfAST
			}
		}
	}

	// Only match full or >=2-segment suffixes within the SAME language family!
	for start := 0; start < len(parts); start++ {
		sub := strings.Join(parts[start:], "/")
		if len(parts)-start < 2 && !hasFileExtension(sub) {
			continue
		}
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: sub}]; len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
		if ids := r.byDirSuf[langSuffixKey{family: fam, suffix: sub}]; len(ids) > 0 && len(ids) <= 64 {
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
		".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".rs", ".go", ".swift", ".dart", ".ex", ".exs", ".zig", ".lua", ".proto", ".bsl":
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

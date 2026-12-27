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

	tryRustPaths := func(baseDir string, modSegs []string, allowRootFallback bool) ([]uint32, bool) {
		for n := len(modSegs); n >= 1; n-- {
			rel := path.Join(append([]string{baseDir}, modSegs[:n]...)...)
			rel = path.Clean(rel)
			for _, cand := range []string{rel + ".rs", rel + "/mod.rs", rel + "/lib.rs", rel + "/main.rs"} {
				if cand != fromFile {
					if id, ok := r.byFile[cand]; ok {
						return []uint32{id}, true
					}
				}
			}
		}
		if allowRootFallback {
			// Fallback to the module root itself (`use crate::TopLevelSym`, `use super::ParentSym` -> `lib.rs`/`main.rs`/`mod.rs`/`<dir>.rs`)!
			cleanBase := path.Clean(baseDir)
			for _, cand := range []string{cleanBase + "/lib.rs", cleanBase + "/main.rs", cleanBase + "/mod.rs", cleanBase + ".rs"} {
				if cand != fromFile {
					if id, ok := r.byFile[cand]; ok {
						return []uint32{id}, true
					}
				}
			}
		}
		return nil, false
	}

	switch segs[0] {
	case "modpath":
		if len(segs) >= 2 {
			customRel := strings.TrimPrefix(strings.Join(segs[1:], "::"), "./")
			cand := path.Clean(path.Join(path.Dir(fromFile), customRel))
			if id, ok := r.byFile[cand]; ok {
				return []uint32{id}, true
			}
		}
		return nil, false
	case "mod":
		if len(segs) >= 2 {
			modName := segs[1]
			baseDir := path.Dir(fromFile)
			baseFile := path.Base(fromFile)
			if baseFile != "lib.rs" && baseFile != "main.rs" && baseFile != "mod.rs" {
				stem := strings.TrimSuffix(baseFile, ".rs")
				if ids, ok := tryRustPaths(path.Join(baseDir, stem), []string{modName}, false); ok {
					return ids, true
				}
			}
			return tryRustPaths(baseDir, []string{modName}, false)
		}
		return nil, false
	case "crate":
		srcRoot := findNearestRustSrcDir(fromFile)
		return tryRustPaths(srcRoot, segs[1:], true)
	case "self":
		baseDir := path.Dir(fromFile)
		baseFile := path.Base(fromFile)
		if baseFile != "lib.rs" && baseFile != "main.rs" && baseFile != "mod.rs" {
			stem := strings.TrimSuffix(baseFile, ".rs")
			return tryRustPaths(path.Join(baseDir, stem), segs[1:], false)
		}
		return tryRustPaths(baseDir, segs[1:], true)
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
		return tryRustPaths(dir, segs[superCount:], true)
	default:
		if crateEntry, ok := r.rustCrates[segs[0]]; ok {
			if len(segs) == 1 {
				if crateEntry.libFile != "" {
					if id, ok := r.byFile[crateEntry.libFile]; ok {
						return []uint32{id}, true
					}
				}
				if id, ok := r.byFile[path.Join(crateEntry.srcDir, "lib.rs")]; ok {
					return []uint32{id}, true
				}
			}
			return tryRustPaths(crateEntry.srcDir, segs[1:], true)
		}
	}
	return nil, false
}

// resolveUniversal resolves imports strictly within the SAME language family using relative paths,
// Java/Kotlin wildcard packages, and the Repo Suffix-Trie!
func (r *depResolver) resolveUniversal(fromFile string, lang astcore.Language, target string) ([]uint32, model.EdgeConfidence) {
	fam := langFamily(lang)
	norm := strings.ReplaceAll(strings.TrimSpace(target), `\`, "/")

	// Dart `package:<pkg_name>/foo/bar.dart` -> `lib/foo/bar.dart`
	if fam == "dart" && strings.HasPrefix(norm, "package:") {
		if _, rest, ok := strings.Cut(strings.TrimPrefix(norm, "package:"), "/"); ok && rest != "" {
			cand := "lib/" + rest
			if id, ok := r.byFile[cand]; ok {
				return []uint32{id}, model.ConfAST
			}
			if ids := r.bySuffix[langSuffixKey{family: fam, suffix: strings.ToLower(cand)}]; len(ids) > 0 && len(ids) <= 4 {
				return ids, model.ConfAST
			}
		}
	}

	// Same-directory relative lookup FIRST for C/C++ `#include "utils.h"`, Ruby `require_relative "helper"`, Zig `@import("foo.zig")`, Dart `part "x.dart"`
	sameDirCand := path.Clean(path.Join(path.Dir(fromFile), norm))
	if id, ok := r.byFile[sameDirCand]; ok {
		return r.expandCHeaderImplPair(fam, fromFile, []uint32{id}), model.ConfAST
	}
	if fam == "ruby" && !hasFileExtension(sameDirCand) {
		if id, ok := r.byFile[sameDirCand+".rb"]; ok {
			return []uint32{id}, model.ConfAST
		}
	}

	if strings.HasPrefix(norm, "./") || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/") {
		rel := sameDirCand
		if ids := r.bySuffix[langSuffixKey{family: fam, suffix: strings.ToLower(rel)}]; len(ids) > 0 && len(ids) <= 4 {
			return r.expandCHeaderImplPair(fam, fromFile, ids), model.ConfAST
		}
	}

	// Elixir CamelCase module path -> snake_case file path (`MyApp.OrderItem` -> `my_app/order_item.ex`)
	if fam == "elixir" && strings.Contains(norm, ".") {
		var snakeParts []string
		for seg := range strings.SplitSeq(norm, ".") {
			if s := camelToSnake(seg); s != "" {
				snakeParts = append(snakeParts, s)
			}
		}
		if len(snakeParts) > 0 {
			cand := strings.Join(snakeParts, "/") + ".ex"
			if ids := r.bySuffix[langSuffixKey{family: fam, suffix: cand}]; len(ids) > 0 && len(ids) <= 4 {
				return ids, model.ConfAST
			}
			if len(snakeParts) >= 2 {
				tail := strings.Join(snakeParts[1:], "/") + ".ex"
				if ids := r.bySuffix[langSuffixKey{family: fam, suffix: tail}]; len(ids) > 0 && len(ids) <= 4 {
					return ids, model.ConfAST
				}
			}
		}
	}

	// Handle Java/Kotlin wildcard imports (`com.acme.auth.*` -> match `byDirSuf`)
	isWildcardPkg := strings.HasSuffix(norm, ".*") || strings.HasSuffix(norm, "/*")
	if isWildcardPkg {
		norm = strings.TrimSuffix(strings.TrimSuffix(norm, ".*"), "/*")
	}

	// Declared namespace match FIRST (e.g. C# `using SampleGame.Core;` -> `namespace SampleGame.Core`)
	// Works even when C# folder paths don't match namespaces OR when a namespace has >64 files!
	// For Unity C# projects with `.asmdef`, filter strictly by assembly reachability (`r.domRes.asmNamesReachable`)
	// and memoize by `(fromAsm, nsKey)` so repeated `using` directives across hundreds of C# files are O(1)!
	hasCSharpAsm := fam == "c_sharp" && r.domRes != nil && len(r.domRes.asmdefs) > 0
	fromAsm := ""
	if hasCSharpAsm {
		fromAsm = r.domRes.assemblyForFile(fromFile)
	}
	filterReachable := func(ids []uint32) []uint32 {
		if !hasCSharpAsm || len(ids) == 0 {
			return ids
		}
		var out []uint32
		for _, id := range ids {
			if fp := r.fileByID[id]; fp != "" && r.domRes.asmNamesReachable(fromAsm, r.domRes.assemblyForFile(fp)) {
				out = append(out, id)
			}
		}
		return out
	}
	if len(r.byNamespace) > 0 && !hasFileExtension(norm) {
		nsKey := strings.ToLower(strings.TrimSpace(norm))
		if fam == "c_sharp" {
			ck := csNSKey{fromAsm: fromAsm, nsKey: nsKey}
			r.csNSMu.RLock()
			cached, hit := r.csNSCache[ck]
			r.csNSMu.RUnlock()
			if hit {
				if len(cached) > 0 {
					return cached, model.ConfManifest
				}
			} else {
				ids := filterReachable(r.byNamespace[langSuffixKey{family: fam, suffix: nsKey}])
				// C# `using static Game.Core.HealthConfig` or `using HC = Game.Core.HealthConfig`:
				// strip trailing type segment to match parent namespace `Game.Core`!
				if len(ids) == 0 {
					if dot := strings.LastIndexByte(nsKey, '.'); dot > 0 {
						parentNS := nsKey[:dot]
						ids = filterReachable(r.byNamespace[langSuffixKey{family: fam, suffix: parentNS}])
					}
				}
				r.csNSMu.Lock()
				if r.csNSCache == nil {
					r.csNSCache = make(map[csNSKey][]uint32)
				}
				r.csNSCache[ck] = ids
				r.csNSMu.Unlock()
				if len(ids) > 0 {
					return ids, model.ConfManifest
				}
			}
		} else {
			if ids := filterReachable(r.byNamespace[langSuffixKey{family: fam, suffix: nsKey}]); len(ids) > 0 {
				return ids, model.ConfManifest
			}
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
			if ids := filterReachable(r.byPkgSym[langPkgSymKey{family: fam, dirSuf: dirSuf, sym: symLow}]); len(ids) > 0 && len(ids) <= 4 {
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
		if ids := filterReachable(r.bySuffix[langSuffixKey{family: fam, suffix: sub}]); len(ids) > 0 && len(ids) <= 4 {
			return r.expandCHeaderImplPair(fam, fromFile, ids), model.ConfAST
		}
		if ids := filterReachable(r.byDirSuf[langSuffixKey{family: fam, suffix: sub}]); len(ids) > 0 && len(ids) <= 64 {
			return ids, model.ConfAST
		}
	}
	if len(parts) >= 3 {
		parent := strings.Join(parts[:len(parts)-1], "/")
		if ids := filterReachable(r.bySuffix[langSuffixKey{family: fam, suffix: parent}]); len(ids) > 0 && len(ids) <= 4 {
			return ids, model.ConfAST
		}
	}
	return nil, model.ConfAST
}

// expandCHeaderImplPair pairs resolved C/C++ headers (`foo.h`/`foo.hpp`/`foo.hh`) with their
// sibling implementation file (`foo.cpp`/`foo.cc`/`foo.cxx`/`foo.c`) in the same directory so
// `#include "pricing.h"` connects callers to both header and implementation for blast-radius & tests!
func (r *depResolver) expandCHeaderImplPair(fam, fromFile string, ids []uint32) []uint32 {
	if fam != "c" || len(ids) == 0 {
		return ids
	}
	out := make([]uint32, 0, len(ids)*2)
	seen := make(map[uint32]bool, len(ids)*2)
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
		fp := r.fileByID[id]
		if fp == "" {
			continue
		}
		ext := strings.ToLower(path.Ext(fp))
		if ext != ".h" && ext != ".hpp" && ext != ".hh" && ext != ".hxx" {
			continue
		}
		stem := strings.TrimSuffix(fp, path.Ext(fp))
		for _, implExt := range []string{".cpp", ".cc", ".cxx", ".c", ".mm", ".m"} {
			cand := stem + implExt
			if cand == fromFile {
				continue
			}
			if implID, ok := r.byFile[cand]; ok && !seen[implID] {
				seen[implID] = true
				out = append(out, implID)
			}
		}
	}
	return out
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

func camelToSnake(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 && s[i-1] >= 'a' && s[i-1] <= 'z' {
				b.WriteByte('_')
			}
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

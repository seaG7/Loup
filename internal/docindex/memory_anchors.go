package docindex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	anchorBlockCommentRe = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	anchorLineCommentRe  = regexp.MustCompile(`(?://|#).*$`)
	anchorSpaceRe        = regexp.MustCompile(`\s+`)
)

// ValidateMemoryAnchors validates user-provided `path#Symbol` AST anchors against unsafe prompt runes,
// NUL bytes, absolute paths, and `..` parent traversal.
func ValidateMemoryAnchors(anchors []string) ([]string, error) {
	seen := make(map[string]bool, len(anchors))
	out := make([]string, 0, len(anchors))
	for _, raw := range anchors {
		if HasUnsafePromptRunes([]byte(raw)) || strings.ContainsRune(raw, 0) {
			return nil, errors.New("rejected unsafe control/unicode runes in memory anchor")
		}
		clean, ok := normalizeMemoryAnchor(raw)
		if !ok {
			return nil, fmt.Errorf("invalid memory anchor %q (expected repo-relative path#Symbol without '..')", raw)
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out, nil
}

// SanitizeMemoryAnchors filters out malformed/unsafe anchors when reading `.loup/memory.jsonl`.
func SanitizeMemoryAnchors(anchors []string) []string {
	out := make([]string, 0, len(anchors))
	for _, raw := range anchors {
		if HasUnsafePromptRunes([]byte(raw)) || strings.ContainsRune(raw, 0) {
			continue
		}
		if clean, ok := normalizeMemoryAnchor(raw); ok {
			out = append(out, clean)
		}
	}
	return out
}

func normalizeMemoryAnchor(raw string) (string, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	if s == "" {
		return "", false
	}
	filePart, symPart, hasHash := strings.Cut(s, "#")
	filePart = strings.TrimPrefix(strings.TrimSpace(filePart), "./")
	symPart = strings.TrimSpace(symPart)
	if !hasHash || filePart == "" || symPart == "" {
		return "", false
	}
	if strings.HasPrefix(filePart, "/") || (len(filePart) >= 2 && filePart[1] == ':') {
		return "", false
	}
	for seg := range strings.SplitSeq(filePart, "/") {
		if seg == ".." || seg == "" {
			return "", false
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(filePart))
	if cleaned == "." || strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned + "#" + symPart, true
}

// NormalizeTypeOnlySignature normalizes a symbol signature by stripping comments, collapsing whitespace,
// and dropping Go/TS/Python parameter names so harmless parameter renames NEVER trigger false staleness!
func NormalizeTypeOnlySignature(sig string) string {
	s := anchorBlockCommentRe.ReplaceAllString(sig, " ")
	s = anchorLineCommentRe.ReplaceAllString(s, " ")
	s = strings.TrimSpace(anchorSpaceRe.ReplaceAllString(s, " "))
	if s == "" {
		return ""
	}
	// Strip parameter names inside the first top-level `(...)` parameter list.
	openIdx := strings.IndexByte(s, '(')
	if openIdx < 0 {
		return s
	}
	// Go method receivers: `func (r *Repo) Name(a int, b string) error` -> skip receiver parens!
	if strings.HasPrefix(s, "func (") {
		if recvEnd := findMatchingParen(s, openIdx); recvEnd > openIdx {
			if nextOpen := strings.IndexByte(s[recvEnd+1:], '('); nextOpen >= 0 {
				openIdx = recvEnd + 1 + nextOpen
			}
		}
	}
	closeIdx := findMatchingParen(s, openIdx)
	if closeIdx <= openIdx {
		return s
	}
	paramsRaw := strings.TrimSpace(s[openIdx+1 : closeIdx])
	if paramsRaw == "" {
		return s
	}
	normParams := normalizeParamListTypes(paramsRaw)
	return s[:openIdx+1] + normParams + s[closeIdx:]
}

func findMatchingParen(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '<', '{':
			depth++
		case ')', ']', '>', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if start <= len(s) {
		if tail := strings.TrimSpace(s[start:]); tail != "" {
			parts = append(parts, tail)
		}
	}
	return parts
}

func normalizeParamListTypes(paramsRaw string) string {
	parts := splitTopLevelCommas(paramsRaw)
	types := make([]string, len(parts))
	for i, p := range parts {
		types[i] = extractParamType(p)
	}
	// Go grouped parameter types: `(a, b string)` -> first item has empty type, inherit from next typed item!
	for i := len(types) - 2; i >= 0; i-- {
		if types[i] == "" && types[i+1] != "" {
			types[i] = types[i+1]
		}
	}
	for i, t := range types {
		if t == "" {
			types[i] = "_"
		}
	}
	return strings.Join(types, ", ")
}

func extractParamType(param string) string {
	p := strings.TrimSpace(param)
	if p == "" {
		return ""
	}
	// Strip default value (`= ...`)
	if lhs, _, hasEq := strings.Cut(p, "="); hasEq {
		p = strings.TrimSpace(lhs)
	}
	// TS / Python / Rust colon annotation: `name?: Type` or `name: Type`
	if _, rhs, hasColon := strings.Cut(p, ":"); hasColon {
		return strings.TrimSpace(rhs)
	}
	// Go style: `name Type` or `name ...Type` vs bare `Type` (`*Foo`, `[]byte`, `context.Context`)
	fields := strings.Fields(p)
	if len(fields) == 1 {
		tok := fields[0]
		if strings.HasPrefix(tok, "*") || strings.HasPrefix(tok, "[]") || strings.HasPrefix(tok, "map[") || strings.Contains(tok, ".") || strings.HasPrefix(tok, "...") {
			return tok
		}
		// Likely a Go grouped parameter name (`a` in `a, b string`) or untyped Python/JS param!
		return ""
	}
	// Multi-token Go/C/Java parameter: drop leading identifier name, keep full type expression!
	if isIdentToken(fields[0]) && fields[0] != "func" && fields[0] != "chan" && fields[0] != "struct" && fields[0] != "interface" {
		return strings.Join(fields[1:], " ")
	}
	return p
}

func isIdentToken(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 && !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// HashAnchorSignature returns a stable 12-hex SHA-256 digest of a symbol's type-only normalized signature.
func HashAnchorSignature(sig string) string {
	norm := NormalizeTypeOnlySignature(sig)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:6])
}

// ComputeAnchorHashes resolves `path#Symbol` anchors against parsed FileFacts and computes their type-only hashes.
func ComputeAnchorHashes(anchors []string, files []*astcore.FileFacts) (hashes map[string]string, missing []string) {
	byFile := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byFile[filepath.ToSlash(f.Path)] = f
		}
	}
	hashes = make(map[string]string, len(anchors))
	for _, anchor := range anchors {
		fp, sym, ok := strings.Cut(anchor, "#")
		if !ok {
			missing = append(missing, anchor)
			continue
		}
		ff := byFile[filepath.ToSlash(fp)]
		if ff == nil {
			missing = append(missing, anchor)
			continue
		}
		sig, found := findSymbolSignatureInFacts(ff, sym)
		if !found {
			missing = append(missing, anchor)
			continue
		}
		hashes[anchor] = HashAnchorSignature(sig)
	}
	return hashes, missing
}

// MemoryAnchorDriftStatus checks whether any AST anchor on `rec` is missing or has a changed type-only signature.
func MemoryAnchorDriftStatus(rec model.MemoryRecord, filesByPath map[string]*astcore.FileFacts) (stale bool, reason string) {
	if len(rec.Anchors) == 0 {
		return false, ""
	}
	for _, anchor := range rec.Anchors {
		fp, sym, ok := strings.Cut(anchor, "#")
		if !ok {
			continue
		}
		ff := filesByPath[filepath.ToSlash(fp)]
		if ff == nil {
			return true, fmt.Sprintf("anchored file %s missing", fp)
		}
		sig, found := findSymbolSignatureInFacts(ff, sym)
		if !found {
			return true, fmt.Sprintf("anchored symbol %s missing", anchor)
		}
		if want := rec.AnchorHashes[anchor]; want != "" {
			got := HashAnchorSignature(sig)
			if got != want {
				return true, fmt.Sprintf("anchored symbol %s signature changed", anchor)
			}
		}
	}
	return false, ""
}

func findSymbolSignatureInFacts(ff *astcore.FileFacts, symName string) (string, bool) {
	for _, s := range ff.Symbols {
		if s.Name == symName || (s.ParentSym != "" && s.ParentSym+"."+s.Name == symName) {
			sig := strings.TrimSpace(s.Signature)
			if sig == "" {
				sig = s.Kind + " " + s.Name
			}
			return sig, true
		}
	}
	return "", false
}

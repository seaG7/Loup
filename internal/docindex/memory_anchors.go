package docindex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	anchorBlockCommentRe = model.NewLazyRegexp(`/\*[\s\S]*?\*/`)
	anchorLineCommentRe  = model.NewLazyRegexp(`(?m)(?://|#).*$`)
	anchorSpaceRe        = model.NewLazyRegexp(`\s+`)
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

// NormalizeTypeOnlySignature normalizes a symbol signature by stripping comments (string-safely!),
// collapsing whitespace, and dropping Go/TS/Python parameter names so harmless parameter renames
// NEVER trigger false staleness and default string literals like `sep="#"` or `sep=")"` never corrupt parsing!
func NormalizeTypeOnlySignature(sig string) string {
	s := stripSignatureCommentsSafe(sig)
	s = strings.TrimSpace(anchorSpaceRe.ReplaceAllString(s, " "))
	if s == "" {
		return ""
	}
	// Strip parameter names inside the first top-level `(...)` parameter list.
	openIdx := strings.IndexByte(s, '(')
	if openIdx < 0 {
		return s
	}
	// Go method receivers: `func (r *Repo) Name(a int, b string) (out int, err error)`
	// Strip receiver identifier name too so `func (g *Graph)` -> `func (gr *Graph)` is 0% FP!
	isGoFunc := strings.HasPrefix(s, "func ") || strings.HasPrefix(s, "func(")
	if strings.HasPrefix(s, "func (") {
		if recvEnd := findMatchingParen(s, openIdx); recvEnd > openIdx {
			recvType := normalizeParamListTypes(strings.TrimSpace(s[openIdx+1:recvEnd]), true)
			s = s[:openIdx+1] + recvType + s[recvEnd:]
			newRecvEnd := openIdx + 1 + len(recvType)
			if nextOpen := strings.IndexByte(s[newRecvEnd+1:], '('); nextOpen >= 0 {
				openIdx = newRecvEnd + 1 + nextOpen
			}
		}
	}
	closeIdx := findMatchingParen(s, openIdx)
	if closeIdx <= openIdx {
		return s
	}
	paramsRaw := strings.TrimSpace(s[openIdx+1 : closeIdx])
	tail := s[closeIdx+1:]
	// Normalize Go named return list `(res int, err error)` -> `(int, error)`!
	if isGoFunc {
		trimmedTail := strings.TrimSpace(tail)
		if strings.HasPrefix(trimmedTail, "(") {
			if retClose := findMatchingParen(trimmedTail, 0); retClose > 1 {
				retInner := strings.TrimSpace(trimmedTail[1:retClose])
				normRet := normalizeParamListTypes(retInner, true)
				tail = " (" + normRet + ")" + trimmedTail[retClose+1:]
			}
		}
	}
	if paramsRaw == "" {
		return s[:closeIdx+1] + tail
	}
	normParams := normalizeParamListTypes(paramsRaw, isGoFunc)
	return s[:openIdx+1] + normParams + ")" + tail
}

// stripSignatureCommentsSafe strips `/* ... */`, `// ...`, and Python `# ...` comments ONLY outside quoted strings
// (supporting triple-quoted `"""..."""`/`'''...'''` literals!) while preserving JS/TS `#private` member identifiers!
func stripSignatureCommentsSafe(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	trimmed := strings.TrimSpace(s)
	isPythonSig := strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") || strings.HasPrefix(trimmed, "class ") || strings.HasPrefix(trimmed, "@")
	var quote byte
	triple := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if triple {
				if c == quote && i+2 < len(s) && s[i+1] == quote && s[i+2] == quote {
					b.WriteString(s[i : i+3])
					i += 2
					quote = 0
					triple = false
					continue
				}
				b.WriteByte(c)
				if c == '\\' && i+1 < len(s) {
					i++
					b.WriteByte(s[i])
				}
				continue
			}
			b.WriteByte(c)
			if c == '\\' && quote != '`' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if (c == '"' || c == '\'') && i+2 < len(s) && s[i+1] == c && s[i+2] == c {
			quote = c
			triple = true
			b.WriteString(s[i : i+3])
			i += 2
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			triple = false
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			b.WriteByte(' ')
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			b.WriteByte(' ')
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '#' {
			// Preserve JS/TS `#privateMethod(...)` / `#privateField` in non-Python signatures!
			if !isPythonSig && i+1 < len(s) && isIdentStartByte(s[i+1]) {
				b.WriteByte(c)
				continue
			}
			b.WriteByte(' ')
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isIdentStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func advanceSigQuote(s string, i int, quote *byte, triple *bool) int {
	c := s[i]
	if *quote != 0 {
		if *triple {
			if c == *quote && i+2 < len(s) && s[i+1] == *quote && s[i+2] == *quote {
				*quote = 0
				*triple = false
				return i + 2
			}
			if c == '\\' && i+1 < len(s) {
				return i + 1
			}
			return i
		}
		if c == '\\' && *quote != '`' && i+1 < len(s) {
			return i + 1
		}
		if c == *quote {
			*quote = 0
		}
		return i
	}
	if (c == '"' || c == '\'') && i+2 < len(s) && s[i+1] == c && s[i+2] == c {
		*quote = c
		*triple = true
		return i + 2
	}
	if c == '"' || c == '\'' || c == '`' {
		*quote = c
		*triple = false
	}
	return i
}

func findMatchingParen(s string, openIdx int) int {
	depth := 0
	var quote byte
	triple := false
	for i := openIdx; i < len(s); i++ {
		if quote != 0 || s[i] == '"' || s[i] == '\'' || s[i] == '`' {
			i = advanceSigQuote(s, i, &quote, &triple)
			continue
		}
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
	var quote byte
	triple := false
	for i := 0; i < len(s); i++ {
		if quote != 0 || s[i] == '"' || s[i] == '\'' || s[i] == '`' {
			i = advanceSigQuote(s, i, &quote, &triple)
			continue
		}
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

func normalizeParamListTypes(paramsRaw string, isGoStyle bool) string {
	parts := splitTopLevelCommas(paramsRaw)
	types := make([]string, len(parts))
	hasColonSyntax := strings.Contains(paramsRaw, ":")
	for i, p := range parts {
		types[i] = extractParamType(p, isGoStyle && !hasColonSyntax)
	}
	// Go grouped parameter types: `(a, b string)` -> inherit from next typed item ONLY for Go-style signatures!
	if isGoStyle && !hasColonSyntax {
		for i := len(types) - 2; i >= 0; i-- {
			if types[i] == "" && types[i+1] != "" {
				types[i] = types[i+1]
			}
		}
	}
	for i, t := range types {
		if t == "" {
			types[i] = "_"
		}
	}
	return strings.Join(types, ", ")
}

func extractParamType(param string, isGoStyle bool) string {
	p := strings.TrimSpace(param)
	if p == "" {
		return ""
	}
	// Preserve Python/Rust receiver tokens verbatim (never overwrite with arg2's type!).
	switch p {
	case "self", "cls", "&self", "&mut self", "mut self":
		return p
	}
	// Strip default value ONLY at top-level `=` (never splitting TS `=>`, `==`, `!=`, `<=`, `>=`!).
	if eqIdx := findTopLevelDefaultEq(p); eqIdx >= 0 {
		p = strings.TrimSpace(p[:eqIdx])
	}
	// TS / Python / Rust colon annotation: `name?: Type` or `name: Type` (preserve `?` optionality!).
	if lhs, rhs, hasColon := strings.Cut(p, ":"); hasColon {
		opt := ""
		if strings.HasSuffix(strings.TrimSpace(lhs), "?") {
			opt = "?"
		}
		return opt + normalizeNestedFnType(strings.TrimSpace(rhs))
	}
	// Go style: `name Type` or `name ...Type` vs bare `Type` (`int`, `error`, `*Foo`, `[]byte`, `context.Context`)
	fields := strings.Fields(p)
	if len(fields) == 1 {
		tok := fields[0]
		if strings.HasPrefix(tok, "*") || strings.HasPrefix(tok, "[]") || strings.HasPrefix(tok, "map[") || strings.Contains(tok, ".") || strings.HasPrefix(tok, "...") || (isGoStyle && isGoBuiltinType(tok)) {
			return tok
		}
		return ""
	}
	if isIdentToken(fields[0]) && fields[0] != "func" && fields[0] != "chan" && fields[0] != "struct" && fields[0] != "interface" {
		return normalizeNestedFnType(strings.Join(fields[1:], " "))
	}
	return p
}

// normalizeNestedFnType recursively strips parameter names inside nested callback types
// such as TS `(x: number) => void` or Go `func(x int) error`.
func normalizeNestedFnType(typ string) string {
	t := strings.TrimSpace(typ)
	if strings.HasPrefix(t, "(") {
		if closeIdx := findMatchingParen(t, 0); closeIdx > 1 && strings.Contains(t[closeIdx+1:], "=>") {
			inner := normalizeParamListTypes(strings.TrimSpace(t[1:closeIdx]), false)
			return "(" + inner + ")" + t[closeIdx+1:]
		}
	}
	if strings.HasPrefix(t, "func(") {
		if closeIdx := findMatchingParen(t, 4); closeIdx > 5 {
			inner := normalizeParamListTypes(strings.TrimSpace(t[5:closeIdx]), true)
			return "func(" + inner + ")" + t[closeIdx+1:]
		}
	}
	return t
}

func findTopLevelDefaultEq(s string) int {
	depth := 0
	var quote byte
	triple := false
	for i := 0; i < len(s); i++ {
		if quote != 0 || s[i] == '"' || s[i] == '\'' || s[i] == '`' {
			i = advanceSigQuote(s, i, &quote, &triple)
			continue
		}
		switch s[i] {
		case '(', '[', '<', '{':
			depth++
		case ')', ']', '>', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				prev := byte(0)
				if i > 0 {
					prev = s[i-1]
				}
				next := byte(0)
				if i+1 < len(s) {
					next = s[i+1]
				}
				if next == '>' || next == '=' || prev == '=' || prev == '!' || prev == '<' || prev == '>' {
					continue
				}
				return i
			}
		}
	}
	return -1
}

func isGoBuiltinType(tok string) bool {
	switch tok {
	case "any", "bool", "byte", "comparable", "complex64", "complex128", "error",
		"float32", "float64", "int", "int8", "int16", "int32", "int64",
		"rune", "string", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr":
		return true
	}
	return false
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
	return MemoryAnchorDriftStatusWithRaw(rec, filesByPath, nil)
}

// MemoryAnchorDriftStatusWithRaw checks signature drift AND (when `rec.AnchorBodyHashes` is present and
// `rawLookup` returns the file's live source bytes) semantic body drift on leaf callables/constants!
func MemoryAnchorDriftStatusWithRaw(rec model.MemoryRecord, filesByPath map[string]*astcore.FileFacts, rawLookup func(path string) []byte) (stale bool, reason string) {
	if len(rec.Anchors) == 0 {
		return false, ""
	}
	for _, anchor := range rec.Anchors {
		fp, sym, ok := strings.Cut(anchor, "#")
		if !ok {
			continue
		}
		normFP := filepath.ToSlash(fp)
		ff := filesByPath[normFP]
		if ff == nil {
			return true, fmt.Sprintf("anchored file %s missing", fp)
		}
		decl, found := findSymbolDeclInFacts(ff, sym)
		if !found {
			if cand := findPossibleRenamedSymbol(ff, sym, rec.AnchorBodyHashes[anchor], normFP, rawLookup); cand != "" {
				return true, fmt.Sprintf("anchored symbol %s missing (possible rename: %s#%s)", anchor, normFP, cand)
			}
			return true, fmt.Sprintf("anchored symbol %s missing", anchor)
		}
		sig := strings.TrimSpace(decl.Signature)
		if sig == "" {
			sig = decl.Kind + " " + decl.Name
		}
		if want := rec.AnchorHashes[anchor]; want != "" {
			got := HashAnchorSignature(sig)
			if got != want {
				return true, fmt.Sprintf("anchored symbol %s signature changed", anchor)
			}
		}
		if wantBody := rec.AnchorBodyHashes[anchor]; wantBody != "" && rawLookup != nil && isBodyHashableSymbol(decl) {
			if raw := rawLookup(normFP); len(raw) > 0 {
				if bodySlice := extractSymbolSourceSlice(raw, decl); bodySlice != "" {
					if gotBody := HashAnchorBody(ff.Lang, normFP, bodySlice); gotBody != "" && gotBody != wantBody {
						return true, fmt.Sprintf("anchored symbol %s implementation changed (signature unchanged)", anchor)
					}
				}
			}
		}
	}
	return false, ""
}

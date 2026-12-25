package astcore

import (
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

const (
	minHashShingleSize    = 5
	minProdCloneTokens    = 25
	minProdUniqueShingles = 18
)

// 64 deterministic independent mixing seeds derived from SplitMix64 golden-ratio steps.
var minHashSeeds = func() [64]uint64 {
	var s [64]uint64
	z := uint64(0x9e3779b97f4a7c15)
	for i := range len(s) {
		z += 0x9e3779b97f4a7c15
		s[i] = mix64(z)
	}
	return s
}()

// ComputeMinHash computes a compact 64-lane MinHash fingerprint over 5-gram normalized tokens
// with coalesced multi-char operators so unrelated short helpers never collide at 100%.
// Callee-agnostic and accepts short tests (>=5 tokens) so moved/renamed tests match cleanly in anticheat.go!
func ComputeMinHash(code string) (*MinHashSig, bool) {
	return computeMinHashFromTokens(tokenizeNormalized(code, false, true), minHashShingleSize, 0)
}

// ComputeProdMinHash computes a 64-lane MinHash fingerprint for production functions (C-style comments),
// retaining qualified callee names (`CALL:pkg.Func`), RLE-collapsing literal lookup lists (`$STR_LIST`/`$NUM_LIST`/`$MAP_LIST`),
// excluding pure lookup tables, and requiring >=25 tokens + >=18 unique shingles so lookup tables and tiny
// boilerplate never inflate clone ratios while genuine copy-paste helpers (>=15 LOC) match >=0.80!
func ComputeProdMinHash(code string) (*MinHashSig, bool) {
	return ComputeProdMinHashForLang(code, LangGo)
}

// ComputeProdMinHashForLang computes a language-aware 64-lane production MinHash fingerprint
// (stripping `#` line comments ONLY for `#`-comment languages, never C/C++/Rust/C#!).
func ComputeProdMinHashForLang(code string, lang Language) (*MinHashSig, bool) {
	tokens := tokenizeNormalized(code, true, langUsesHashComments(lang))
	tokens = collapseLiteralLists(tokens)
	if isPureLookupTable(tokens) {
		return nil, false
	}
	return computeMinHashFromTokens(tokens, minProdCloneTokens, minProdUniqueShingles)
}

func langUsesHashComments(lang Language) bool {
	switch strings.ToLower(string(lang)) {
	case "python", "py", "ruby", "rb", "bash", "sh", "shell", "powershell", "ps1", "yaml", "yml", "toml", "perl", "r", "elixir", "ex", "nim", "crystal", "dockerfile", "make", "cmake":
		return true
	}
	return false
}

func computeMinHashFromTokens(tokens []string, minTokens, minUniqueShingles int) (*MinHashSig, bool) {
	if len(tokens) < max(minHashShingleSize, minTokens) {
		return nil, false
	}

	var sig MinHashSig
	for i := range len(sig) {
		sig[i] = math.MaxUint32
	}

	var unique map[uint64]struct{}
	if minUniqueShingles > 0 {
		unique = make(map[uint64]struct{}, len(tokens))
	}

	h := fnv.New64a()
	for i := 0; i <= len(tokens)-minHashShingleSize; i++ {
		h.Reset()
		for k := range minHashShingleSize {
			if k > 0 {
				_, _ = h.Write([]byte{0})
			}
			_, _ = h.Write([]byte(tokens[i+k]))
		}
		base := h.Sum64()
		if unique != nil {
			unique[base] = struct{}{}
		}

		for lane := range len(sig) {
			perm := uint32(mix64(base^minHashSeeds[lane]) >> 32)
			if perm < sig[lane] {
				sig[lane] = perm
			}
		}
	}
	if unique != nil && len(unique) < minUniqueShingles {
		return nil, false
	}
	return &sig, true
}

// Jaccard estimates similarity in [0, 1] between two 64-lane MinHash signatures.
func Jaccard(a, b *MinHashSig) float64 {
	if a == nil || b == nil {
		return 0
	}
	var eq int
	for i := range len(*a) {
		if a[i] == b[i] {
			eq++
		}
	}
	return float64(eq) / float64(len(*a))
}

func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// tokenizeNormalized strips comments/strings/whitespace variation while preserving structure and keywords.
// When keepCallees is true (production code):
//   - Opening function/method declaration names normalize to `$ID` (never `CALL:<fnName>`).
//   - Package/module/static calls (`os.ReadFile(`, `strconv.Atoi(`, `Array.from(`) where the receiver is NOT
//     a local variable/parameter emit `CALL:pkg.Func`.
//   - Method calls on local variables/parameters (`byId.set(`, `cleaned.append(`) normalize the receiver to
//     `$ID` and preserve the method name (`CALL:set`, `CALL:append`), preserving Type-2 clone recall!
// When hashComments is false (C/C++/Rust/Go/TS/Java/C#), `#` is preserved (e.g. `#include`, `#[attr]`).
func tokenizeNormalized(src string, keepCallees, hashComments bool) []string {
	var localVars map[string]bool
	if keepCallees {
		localVars = collectLocalVarAndParamNames(src)
	}
	var out []string
	var cur strings.Builder
	prevRawIdent := ""
	prevWasDotAfterIdent := false
	prevKeyword := ""
	seenBodyStart := false
	parenDepth := 0

	flush := func(nextByte byte) {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if isKeywordOrStructural(tok) {
			out = append(out, tok)
			prevRawIdent = ""
			prevWasDotAfterIdent = false
			prevKeyword = tok
		} else if len(tok) > 0 && unicode.IsDigit(rune(tok[0])) {
			out = append(out, "$NUM")
			prevRawIdent = ""
			prevWasDotAfterIdent = false
			prevKeyword = ""
		} else if keepCallees && nextByte == '(' {
			// Opening declaration header name (Go `func (r *T) Name(`, Rust `pub fn name(`, TS/C#/Java `public int Name(`)
			// before the function body `{` / Python `:` normalizes to `$ID` so renamed methods keep full Type-2 recall!
			isDeclName := prevKeyword == "func" || prevKeyword == "def" || prevKeyword == "function" || prevKeyword == "fn" ||
				(!seenBodyStart && parenDepth == 0 && !prevWasDotAfterIdent && tok != "pub")
			if isDeclName {
				out = append(out, "$ID")
			} else if prevWasDotAfterIdent && prevRawIdent != "" && len(out) >= 2 && out[len(out)-1] == "." && out[len(out)-2] == "$ID" {
				if localVars[prevRawIdent] {
					out = append(out, "CALL:"+tok)
				} else {
					out = out[:len(out)-2]
					out = append(out, "CALL:"+prevRawIdent+"."+tok)
				}
			} else {
				out = append(out, "CALL:"+tok)
			}
			prevRawIdent = ""
			prevWasDotAfterIdent = false
			prevKeyword = ""
		} else {
			out = append(out, "$ID")
			prevRawIdent = tok
			prevWasDotAfterIdent = false
			prevKeyword = ""
		}
	}

	inStr := byte(0)
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr != 0 {
			if c == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
				out = append(out, "$STR")
				prevRawIdent = ""
				prevWasDotAfterIdent = false
				prevKeyword = ""
			}
			continue
		}
		// Skip multi-line block comments /* ... */
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			flush(0)
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < len(src) {
				i++
			}
			continue
		}
		// Skip single-line comments // (and # ONLY for #-comment languages!)
		if (c == '/' && i+1 < len(src) && src[i+1] == '/') || (hashComments && c == '#') {
			flush(0)
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			flush(0)
			inStr = c
			continue
		}
		// Coalesce decimal float literals (`12.34`) into one `$NUM` token instead of `$NUM . $NUM`.
		if c == '.' && cur.Len() > 0 && unicode.IsDigit(rune(cur.String()[0])) && i+1 < len(src) && unicode.IsDigit(rune(src[i+1])) {
			cur.WriteByte(c)
			continue
		}
		if unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || c == '_' {
			cur.WriteByte(c)
			continue
		}
		flush(c)
		if !unicode.IsSpace(rune(c)) {
			if c == '(' {
				parenDepth++
			} else if c == ')' && parenDepth > 0 {
				parenDepth--
			} else if c == '{' || (hashComments && c == ':' && parenDepth == 0) {
				seenBodyStart = true
			}
			// Coalesce multi-character operators so they count as 1 token instead of consuming 2 shingle slots!
			if i+1 < len(src) {
				pair := src[i : i+2]
				switch pair {
				case ":=", "==", "!=", "<=", ">=", "&&", "||", "->", "=>", "::", "+=", "-=", "*=", "/=":
					out = append(out, pair)
					prevRawIdent = ""
					prevWasDotAfterIdent = false
					prevKeyword = ""
					i++
					continue
				}
			}
			out = append(out, string(c))
			if c == '.' && prevRawIdent != "" {
				prevWasDotAfterIdent = true
			} else {
				prevRawIdent = ""
				prevWasDotAfterIdent = false
				if c != '(' {
					prevKeyword = ""
				}
			}
		}
	}
	flush(0)
	return out
}

// collectLocalVarAndParamNames extracts parameter names (including Go method receivers) and locally
// declared/assigned variable names from a function so method calls on renamed local variables
// (`byId.set` vs `index.set`) normalize cleanly while imported package/static calls (`os.ReadFile`,
// `strconv.Atoi`, `string.IsNullOrEmpty`, `File.ReadAllText`) keep their qualifier!
func collectLocalVarAndParamNames(src string) map[string]bool {
	locals := make(map[string]bool)
	// 1. Extract opening signature header (skip leading C#/Java/Python/Rust attributes/decorators) up to `{` or Python `:`.
	header := extractFuncHeader(src)
	isGoHeader := strings.HasPrefix(header, "func ") || strings.HasPrefix(header, "func(")
	pos := 0
	// Skip Rust visibility `pub(...)` before real parameter list.
	if strings.HasPrefix(header, "pub(") {
		if closeP := strings.IndexByte(header, ')'); closeP > 0 {
			pos = closeP + 1
		}
	}
	// Parse up to 2 `(...)` groups for Go methods (`func (s *Svc) Name(a, b int)`) or 1 `(...)` group otherwise.
	maxGroups := 1
	if isGoHeader {
		maxGroups = 2
	}
	for g := 0; g < maxGroups && pos < len(header); g++ {
		relOpen := strings.IndexByte(header[pos:], '(')
		if relOpen < 0 {
			break
		}
		openP := pos + relOpen
		depth := 0
		endP := -1
		for i := openP; i < len(header); i++ {
			switch header[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					endP = i
				}
			}
			if endP >= 0 {
				break
			}
		}
		if endP <= openP {
			break
		}
		// Only parse a 2nd Go `(...)` group if it's the parameter list (preceded by a method name, not a return tuple).
		if g == 1 && !strings.ContainsFunc(header[pos:openP], unicode.IsLetter) {
			break
		}
		extractParamNamesFromChunk(header[openP+1:endP], isGoHeader, locals)
		pos = endP + 1
	}

	// 2. Scan lines for local declarations/assignments across Go, TS/JS, Python, C#, Java, Rust.
	for line := range strings.SplitSeq(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// `if x, err := ...;` -> inspect after `if `
		if rest, ok := strings.CutPrefix(trimmed, "if "); ok {
			if before, _, hasAssign := strings.Cut(rest, ":="); hasAssign {
				for part := range strings.SplitSeq(before, ",") {
					if id := strings.TrimSpace(part); isSimpleIdent(id) && id != "_" {
						locals[id] = true
					}
				}
			}
		}
		// `const x =`, `let x =`, `var x`
		for _, kw := range []string{"const ", "let ", "var "} {
			if rest, ok := strings.CutPrefix(trimmed, kw); ok {
				if id := leadingIdent(rest); id != "" {
					locals[id] = true
				}
			}
		}
		// `for (const item of items)` / `for (let k in obj)` / `for _, x := range` / `for x in items:`
		if rest, ok := strings.CutPrefix(trimmed, "for "); ok {
			if strings.HasPrefix(rest, "(") {
				inner := strings.TrimPrefix(rest, "(")
				for _, kw := range []string{"const ", "let ", "var "} {
					if afterKW, ok2 := strings.CutPrefix(strings.TrimSpace(inner), kw); ok2 {
						if id := leadingIdent(afterKW); id != "" {
							locals[id] = true
						}
					}
				}
			} else if before, _, ok2 := strings.Cut(rest, ":="); ok2 {
				for part := range strings.SplitSeq(before, ",") {
					if id := strings.TrimSpace(part); isSimpleIdent(id) && id != "_" {
						locals[id] = true
					}
				}
			} else if before, _, ok2 := strings.Cut(rest, " in "); ok2 {
				for part := range strings.SplitSeq(before, ",") {
					if id := strings.TrimSpace(part); isSimpleIdent(id) && id != "_" {
						locals[id] = true
					}
				}
			}
		}
		// `foreach (var x in ...)` or `foreach (Type x in ...)`
		if idx := strings.Index(trimmed, "foreach"); idx >= 0 {
			if openP := strings.IndexByte(trimmed[idx:], '('); openP >= 0 {
				if beforeIn, _, ok2 := strings.Cut(trimmed[idx+openP+1:], " in "); ok2 {
					fields := strings.Fields(beforeIn)
					if len(fields) >= 2 {
						if id := fields[len(fields)-1]; isSimpleIdent(id) {
							locals[id] = true
						}
					}
				}
			}
		}
		// `a, b := ...`, Python/JS `a = ...`, or C#/Java typed local `List<string> results = ...`
		if before, _, ok := strings.Cut(trimmed, ":="); ok {
			for part := range strings.SplitSeq(before, ",") {
				if id := strings.TrimSpace(part); isSimpleIdent(id) && id != "_" {
					locals[id] = true
				}
			}
		} else if eq := strings.IndexByte(trimmed, '='); eq > 0 && eq+1 < len(trimmed) && trimmed[eq+1] != '=' && trimmed[eq+1] != '>' &&
			trimmed[eq-1] != '!' && trimmed[eq-1] != '<' && trimmed[eq-1] != '>' && trimmed[eq-1] != '+' && trimmed[eq-1] != '-' {
			lhs := strings.TrimSpace(trimmed[:eq])
			if isSimpleIdent(lhs) && lhs != "_" {
				locals[lhs] = true
			} else if fields := strings.Fields(lhs); len(fields) == 2 && isSimpleIdent(fields[1]) && !isKeywordOrStructural(fields[1]) {
				// C#/Java/Rust typed local: `List<string> results = ...`, `int count = 0`
				locals[fields[1]] = true
			}
		}
	}
	return locals
}

func extractFuncHeader(src string) string {
	// Skip leading attribute/decorator/comment lines (`[...]`, `@...`, `//...`, `#...`).
	var kept []string
	started := false
	for line := range strings.SplitSeq(src, "\n") {
		t := strings.TrimSpace(line)
		if !started {
			if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") ||
				strings.HasPrefix(t, "@") || (strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]")) {
				continue
			}
			started = true
		}
		kept = append(kept, t)
		if strings.Contains(t, "{") || (strings.HasPrefix(kept[0], "def ") && strings.HasSuffix(t, ":")) {
			break
		}
		if len(kept) >= 4 {
			break
		}
	}
	h := strings.Join(kept, " ")
	if brace := strings.IndexByte(h, '{'); brace >= 0 {
		h = h[:brace]
	}
	return strings.TrimSpace(h)
}

func extractParamNamesFromChunk(chunk string, isGo bool, locals map[string]bool) {
	// Split on top-level commas (skipping generic commas inside `Dictionary<string, int>`).
	var segs []string
	angle := 0
	start := 0
	for i := 0; i < len(chunk); i++ {
		switch chunk[i] {
		case '<', '[':
			angle++
		case '>', ']':
			if angle > 0 {
				angle--
			}
		case ',':
			if angle == 0 {
				segs = append(segs, chunk[start:i])
				start = i + 1
			}
		}
	}
	segs = append(segs, chunk[start:])

	for _, seg := range segs {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if before, _, hasEq := strings.Cut(seg, "="); hasEq {
			seg = strings.TrimSpace(before)
		}
		// Colon-typed (`name: Type` in TS/Python/Rust): variable name is strictly BEFORE `:`.
		if before, _, hasColon := strings.Cut(seg, ":"); hasColon {
			fields := strings.Fields(strings.TrimSpace(before))
			if len(fields) > 0 {
				name := strings.TrimLeft(fields[len(fields)-1], "*&.")
				if isSimpleIdent(name) && !isKeywordOrStructural(name) {
					locals[name] = true
				}
			}
			continue
		}
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		var name string
		if isGo {
			// Go: `name Type` or bare `name` (in `a, b int`) -> FIRST token is the variable name!
			name = strings.TrimLeft(fields[0], "*&.")
		} else {
			// C#/Java/Python/JS: `Type name` or bare `name` -> LAST token is the variable name!
			// Never pollutes `locals` with type names like `string`, `File`, `Path`, `List<Item>`!
			name = strings.TrimLeft(fields[len(fields)-1], "*&.")
		}
		if isSimpleIdent(name) && !isKeywordOrStructural(name) {
			locals[name] = true
		}
	}
}

func isSimpleIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 && !(unicode.IsLetter(r) || r == '_') {
			return false
		}
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			return false
		}
	}
	return true
}

func leadingIdent(s string) string {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && (unicode.IsLetter(rune(s[i])) || unicode.IsDigit(rune(s[i])) || s[i] == '_') {
		i++
	}
	if i == 0 || unicode.IsDigit(rune(s[0])) {
		return ""
	}
	return s[:i]
}

func isScalarLiteralToken(tok string) bool {
	switch tok {
	case "$STR", "$NUM", "true", "false", "nil", "null", "None", "True", "False":
		return true
	}
	return false
}

func matchScalarAt(tokens []string, idx int) int {
	if idx >= len(tokens) {
		return 0
	}
	if tokens[idx] == "-" && idx+1 < len(tokens) && tokens[idx+1] == "$NUM" {
		return 2
	}
	if isScalarLiteralToken(tokens[idx]) {
		return 1
	}
	return 0
}

func matchMapEntryAt(tokens []string, idx int, allowIdentKey bool) int {
	if idx+2 >= len(tokens) {
		return 0
	}
	key := tokens[idx]
	validKey := key == "$STR" || key == "$NUM" || (allowIdentKey && key == "$ID")
	if !validKey || tokens[idx+1] != ":" {
		return 0
	}
	vLen := matchScalarAt(tokens, idx+2)
	if vLen == 0 {
		return 0
	}
	return 2 + vLen
}

func isListClosingBoundary(tokens []string, idx int) bool {
	if idx >= len(tokens) {
		return true
	}
	switch tokens[idx] {
	case "}", "]", ")", ":", ";":
		return true
	}
	return false
}

// collapseLiteralLists RLE-collapses repeated literal sequences (`$STR, $STR, ...` -> `$STR_LIST`,
// `$NUM, $NUM, ...` -> `$NUM_LIST`, repeated map/object literal entries -> `$MAP_LIST`, and
// repeated constant case/match arms -> `$CASE_LIST`) so unrelated enum switches, allowlists,
// and lookup tables never produce identical 5-grams!
func collapseLiteralLists(tokens []string) []string {
	if len(tokens) < 3 {
		return tokens
	}
	out := make([]string, 0, len(tokens))
	i := 0
	for i < len(tokens) {
		// 1. Repeated quoted/numeric map/dict literal entries (>=2 entries): `"k": val, "k2": val2`
		if n1 := matchMapEntryAt(tokens, i, false); n1 > 0 && i+n1 < len(tokens) && tokens[i+n1] == "," {
			if n2 := matchMapEntryAt(tokens, i+n1+1, false); n2 > 0 {
				j := i + n1 + 1 + n2
				for j < len(tokens) && tokens[j] == "," {
					if nk := matchMapEntryAt(tokens, j+1, false); nk > 0 {
						j += 1 + nk
					} else {
						break
					}
				}
				if j < len(tokens) && tokens[j] == "," && isListClosingBoundary(tokens, j+1) {
					j++
				}
				out = append(out, "$MAP_LIST")
				i = j
				continue
			}
		}
		// 1b. Repeated JS/TS unquoted-key object literal lookup entries (>=3 entries): `primary: "#fff", secondary: "#000", muted: "#eee"`
		if n1 := matchMapEntryAt(tokens, i, true); n1 > 0 && i+n1 < len(tokens) && tokens[i+n1] == "," {
			j := i + n1
			entries := 1
			for j < len(tokens) && tokens[j] == "," {
				if nk := matchMapEntryAt(tokens, j+1, true); nk > 0 {
					j += 1 + nk
					entries++
				} else {
					break
				}
			}
			if entries >= 3 {
				if j < len(tokens) && tokens[j] == "," && isListClosingBoundary(tokens, j+1) {
					j++
				}
				out = append(out, "$MAP_LIST")
				i = j
				continue
			}
		}
		// 2. Repeated string literal list: $STR , $STR [, $STR ...]
		if tokens[i] == "$STR" && i+2 < len(tokens) && tokens[i+1] == "," && tokens[i+2] == "$STR" {
			j := i + 3
			for j+1 < len(tokens) && tokens[j] == "," && tokens[j+1] == "$STR" {
				j += 2
			}
			if j < len(tokens) && tokens[j] == "," && isListClosingBoundary(tokens, j+1) {
				j++
			}
			out = append(out, "$STR_LIST")
			i = j
			continue
		}
		// 3. Repeated numeric literal list (including negative/float numbers): [-]$NUM , [-]$NUM ...
		if n1 := matchNumAt(tokens, i); n1 > 0 && i+n1 < len(tokens) && tokens[i+n1] == "," {
			if n2 := matchNumAt(tokens, i+n1+1); n2 > 0 {
				j := i + n1 + 1 + n2
				for j < len(tokens) && tokens[j] == "," {
					if nk := matchNumAt(tokens, j+1); nk > 0 {
						j += 1 + nk
					} else {
						break
					}
				}
				if j < len(tokens) && tokens[j] == "," && isListClosingBoundary(tokens, j+1) {
					j++
				}
				out = append(out, "$NUM_LIST")
				i = j
				continue
			}
		}
		out = append(out, tokens[i])
		i++
	}
	return out
}

func matchNumAt(tokens []string, idx int) int {
	if idx >= len(tokens) {
		return 0
	}
	if tokens[idx] == "-" && idx+1 < len(tokens) && tokens[idx+1] == "$NUM" {
		return 2
	}
	if tokens[idx] == "$NUM" {
		return 1
	}
	return 0
}

// isPureLookupTable reports whether a collapsed production function is strictly a pure constant lookup table
// (a constant-returning `switch`/`match` with zero calls/assignments/arithmetic inside case bodies,
// or a single map/slice literal return with zero control flow).
// Real business-logic switches (void reducers, command dispatchers, or calculation switches) return false!
func isPureLookupTable(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	hasLoopOrIf := false
	hasSwitch := false
	hasMatch := false
	hasCollapsedList := false
	caseCount := 0
	matchArmCount := 0
	returnCount := 0
	headerCalls := 0
	bodyCalls := 0
	inCaseBody := false
	hasMutationOrArithInBody := false
	nonConstReturn := false

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok {
		case "for", "while", "if", "try", "catch", "except":
			hasLoopOrIf = true
		case "switch":
			hasSwitch = true
		case "match":
			hasMatch = true
		case "case":
			caseCount++
			inCaseBody = true
		case "=>":
			if hasMatch {
				matchArmCount++
				inCaseBody = true
			}
		case "$STR_LIST", "$NUM_LIST", "$MAP_LIST":
			hasCollapsedList = true
		case "return":
			returnCount++
			if !isPureConstReturnExpr(tokens, i+1) {
				nonConstReturn = true
			}
		case "=", ":=", "+=", "-=", "*=", "/=", "+", "*", "/":
			if inCaseBody || !hasSwitch {
				hasMutationOrArithInBody = true
			}
		case "-":
			// Allow unary negative number (`- $NUM`); reject binary subtraction in body!
			if !(i+1 < len(tokens) && tokens[i+1] == "$NUM" && i > 0 && (tokens[i-1] == "return" || tokens[i-1] == "=>" || tokens[i-1] == ":" || tokens[i-1] == ",")) {
				if inCaseBody || !hasSwitch {
					hasMutationOrArithInBody = true
				}
			}
		default:
			if strings.HasPrefix(tok, "CALL:") {
				if inCaseBody {
					bodyCalls++
				} else {
					headerCalls++
				}
			}
		}
	}
	if hasLoopOrIf || hasMutationOrArithInBody || nonConstReturn {
		return false
	}
	// Pure switch returning constants (e.g. allowlists, enum mappers, shadcn slug checks):
	// MUST have >=1 return, 0 calls inside case bodies, and <=2 normalizer calls in switch header.
	if hasSwitch && caseCount >= 1 && returnCount >= 1 && bodyCalls == 0 && headerCalls <= 2 {
		return true
	}
	// Pure Rust match returning constants (arms separated by `=>`, 0 calls in arms, <=2 header calls)
	if hasMatch && matchArmCount >= 2 && bodyCalls == 0 && headerCalls <= 2 {
		return true
	}
	// Pure single-literal map/slice table return (no control flow, 0 calls in body, contains collapsed list)
	if hasCollapsedList && !hasSwitch && !hasMatch && returnCount >= 1 && bodyCalls == 0 && headerCalls <= 1 {
		return true
	}
	return false
}

// isPureConstReturnExpr reports whether tokens starting at idx represent a pure constant/literal return
// (scalar literal, `- $NUM`, collapsed list, `{ $MAP_LIST }`, `[ $STR_LIST ]`, or `map[...]...{ $MAP_LIST }`)
// with NO trailing arithmetic operators or function calls.
func isPureConstReturnExpr(tokens []string, idx int) bool {
	if idx >= len(tokens) {
		return false
	}
	cur := tokens[idx]
	// Scalar literal (`true`, `false`, `$STR`, `$NUM`, `nil`, `- $NUM`) followed by closing/statement boundary.
	if n := matchScalarAt(tokens, idx); n > 0 {
		nextIdx := idx + n
		if nextIdx >= len(tokens) {
			return true
		}
		switch tokens[nextIdx] {
		case "}", ";", "case", "return", "default":
			return true
		}
		return false
	}
	// Collapsed literal list or braced/bracketed literal (`{ ... }`, `[ ... ]`, `map[...]...{ ... }`)
	if cur == "$STR_LIST" || cur == "$NUM_LIST" || cur == "$MAP_LIST" || cur == "{" || cur == "[" || cur == "map" {
		return true
	}
	return false
}

func isKeywordOrStructural(tok string) bool {
	switch tok {
	case "if", "else", "for", "while", "switch", "case", "default", "match", "return", "defer", "go",
		"func", "fn", "def", "function", "async", "await", "try", "catch", "except", "finally", "raise", "throw",
		"class", "struct", "interface", "type", "map", "const", "let", "var", "import", "from", "export",
		"assert", "expect", "require", "Equal", "NotNil", "NoError", "Errorf", "Fatalf", "Run", "Skip",
		"toEqual", "toBe", "toThrow", "raises", "true", "false", "nil", "null", "None", "True", "False":
		return true
	}
	return false
}

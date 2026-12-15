package astcore

import (
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

const (
	minHashShingleSize   = 5
	minProdCloneTokens   = 25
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
	return computeMinHashFromTokens(tokenizeNormalized(code, false, true), minHashShingleSize)
}

// ComputeProdMinHash computes a 64-lane MinHash fingerprint for production functions (C-style comments),
// retaining callee names (`CALL:<name>`) and requiring >=25 normalized tokens so tiny boilerplate
// getters/dispatchers never inflate clone ratios while genuine copy-paste helpers match >=0.80!
func ComputeProdMinHash(code string) (*MinHashSig, bool) {
	return ComputeProdMinHashForLang(code, LangGo)
}

// ComputeProdMinHashForLang computes a language-aware 64-lane production MinHash fingerprint
// (stripping `#` line comments ONLY for `#`-comment languages, never C/C++/Rust/C#!).
func ComputeProdMinHashForLang(code string, lang Language) (*MinHashSig, bool) {
	return computeMinHashFromTokens(tokenizeNormalized(code, true, langUsesHashComments(lang)), minProdCloneTokens)
}

func langUsesHashComments(lang Language) bool {
	switch strings.ToLower(string(lang)) {
	case "python", "py", "ruby", "rb", "bash", "sh", "shell", "yaml", "yml", "toml", "perl", "r", "elixir", "ex", "nim", "crystal", "dockerfile", "make", "cmake":
		return true
	}
	return false
}

func computeMinHashFromTokens(tokens []string, minTokens int) (*MinHashSig, bool) {
	if len(tokens) < max(minHashShingleSize, minTokens) {
		return nil, false
	}

	var sig MinHashSig
	for i := range len(sig) {
		sig[i] = math.MaxUint32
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

		for lane := range len(sig) {
			perm := uint32(mix64(base^minHashSeeds[lane]) >> 32)
			if perm < sig[lane] {
				sig[lane] = perm
			}
		}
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
// When keepCallees is true (production code), identifiers immediately followed by '(' emit `CALL:<name>`.
// When hashComments is false (C/C++/Rust/Go/TS/Java/C#), `#` is preserved (e.g. `#include`, `#[attr]`).
func tokenizeNormalized(src string, keepCallees, hashComments bool) []string {
	var out []string
	var cur strings.Builder
	flush := func(nextByte byte) {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if isKeywordOrStructural(tok) {
			out = append(out, tok)
		} else if len(tok) > 0 && unicode.IsDigit(rune(tok[0])) {
			out = append(out, "$NUM")
		} else if keepCallees && nextByte == '(' {
			out = append(out, "CALL:"+tok)
		} else {
			out = append(out, "$ID")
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
		if unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || c == '_' {
			cur.WriteByte(c)
			continue
		}
		flush(c)
		if !unicode.IsSpace(rune(c)) {
			// Coalesce multi-character operators (`:=`, `==`, `!=`, `<=`, `>=`, `&&`, `||`, `->`, `=>`, `::`)
			// so they count as 1 token instead of consuming 2 shingle slots!
			if i+1 < len(src) {
				pair := src[i : i+2]
				switch pair {
				case ":=", "==", "!=", "<=", ">=", "&&", "||", "->", "=>", "::", "+=", "-=", "*=", "/=":
					out = append(out, pair)
					i++
					continue
				}
			}
			out = append(out, string(c))
		}
	}
	flush(0)
	return out
}

func isKeywordOrStructural(tok string) bool {
	switch tok {
	case "if", "else", "for", "while", "switch", "case", "match", "return", "defer", "go",
		"func", "def", "function", "async", "await", "try", "catch", "except", "finally", "raise", "throw",
		"class", "struct", "interface", "type", "const", "let", "var", "import", "from", "export",
		"assert", "expect", "require", "Equal", "NotNil", "NoError", "Errorf", "Fatalf", "Run", "Skip",
		"toEqual", "toBe", "toThrow", "raises", "true", "false", "nil", "null", "None", "True", "False":
		return true
	}
	return false
}

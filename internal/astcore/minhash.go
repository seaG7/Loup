package astcore

import (
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

// ComputeMinHash computes a 16-lane MinHash fingerprint over 5-gram normalized tokens
// with coalesced multi-char operators so unrelated short helpers never collide at 100%.
func ComputeMinHash(code string) (MinHashSig, bool) {
	tokens := tokenizeNormalized(code)
	const shingleSize = 5
	if len(tokens) < shingleSize {
		return MinHashSig{}, false
	}

	var sig MinHashSig
	for i := range len(sig) {
		sig[i] = math.MaxUint64
	}

	// 16 fixed odd multipliers for independent universal-style permutations.
	var seeds = [16]uint64{
		0x9e3779b97f4a7c15, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb, 0xd6e8feb86659fd93,
		0xa0761d6478bd642f, 0xe7037ed1a0b428db, 0x8ebc6af09c88c6e3, 0x589965cc75374cc3,
		0x1d8e4e27c47d124f, 0xeb44accab455d165, 0x4be98134a5976fd3, 0x7f4a7c159e3779b9,
		0xc6a4a7935bd1e995, 0x517cc1b727220a95, 0x2545f4914f6cdd1d, 0x91e10da5c79e7b1d,
	}

	h := fnv.New64a()
	for i := 0; i <= len(tokens)-shingleSize; i++ {
		h.Reset()
		for k := range shingleSize {
			if k > 0 {
				_, _ = h.Write([]byte{0})
			}
			_, _ = h.Write([]byte(tokens[i+k]))
		}
		base := h.Sum64()

		for lane := range len(sig) {
			perm := mix64(base ^ seeds[lane])
			if perm < sig[lane] {
				sig[lane] = perm
			}
		}
	}
	return sig, true
}

// Jaccard estimates similarity in [0, 1] between two MinHash signatures.
func Jaccard(a, b MinHashSig) float64 {
	var eq int
	for i := range len(a) {
		if a[i] == b[i] {
			eq++
		}
	}
	return float64(eq) / float64(len(a))
}

func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// tokenizeNormalized strips comments/strings whitespace variation while preserving structure and keywords.
func tokenizeNormalized(src string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if isKeywordOrStructural(tok) {
			out = append(out, tok)
		} else if len(tok) > 0 && unicode.IsDigit(rune(tok[0])) {
			out = append(out, "$NUM")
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
		// Skip single-line comments // and #
		if (c == '/' && i+1 < len(src) && src[i+1] == '/') || c == '#' {
			flush()
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			flush()
			inStr = c
			continue
		}
		if unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || c == '_' {
			cur.WriteByte(c)
			continue
		}
		flush()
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
	flush()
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

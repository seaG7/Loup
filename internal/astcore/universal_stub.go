//go:build grammar_subset

package astcore

import "github.com/odvcencio/gotreesitter/grammars"

// Slim Core-3 builds (`grammar_subset`) ship only the 5 Core-3 grammars (Go, TS/TSX/JS, Python)
// plus pure-Go SQL and declarative `.loup/languages/*.toml` extensions, so the 202-language
// universal tree-sitter fallback is excluded from the binary.
func isSupportedUniversalEntry(_ *grammars.LangEntry) bool { return false }

func parseUniversalTreeSitterFile(_ string, _ *grammars.LangEntry, _ []byte, _ string) (*FileFacts, error) {
	return nil, nil
}

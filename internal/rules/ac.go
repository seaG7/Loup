package rules

import "strings"

// ACMatch describes a single O(n) Aho-Corasick match inside a text buffer.
type ACMatch struct {
	Pattern    string
	PatternIdx int
	Start      int
	End        int
}

type acNode struct {
	next map[rune]int
	fail int
	out  []int
}

// AhoCorasick is a pure-Go, case-insensitive UTF-8 multi-pattern matcher living at Layer 4
// so both Layer 4 (`internal/rules`) and Layer 5 (`internal/verify`) share ONE O(n) automaton.
type AhoCorasick struct {
	nodes    []acNode
	patterns []string
}

// NewAhoCorasick compiles a list of phrases into an immutable case-insensitive automaton.
func NewAhoCorasick(patterns []string) *AhoCorasick {
	ac := &AhoCorasick{
		nodes:    []acNode{{next: make(map[rune]int)}},
		patterns: make([]string, len(patterns)),
	}
	for idx, raw := range patterns {
		p := strings.ToLower(raw)
		ac.patterns[idx] = p
		if p == "" {
			continue
		}
		cur := 0
		for _, r := range p {
			nxt, ok := ac.nodes[cur].next[r]
			if !ok {
				nxt = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{next: make(map[rune]int)})
				ac.nodes[cur].next[r] = nxt
			}
			cur = nxt
		}
		ac.nodes[cur].out = append(ac.nodes[cur].out, idx)
	}

	// Build BFS failure links
	queue := make([]int, 0, len(ac.nodes))
	for _, nxt := range ac.nodes[0].next {
		ac.nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for r, v := range ac.nodes[u].next {
			f := ac.nodes[u].fail
			for f != 0 {
				if _, ok := ac.nodes[f].next[r]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if nxt, ok := ac.nodes[f].next[r]; ok {
				ac.nodes[v].fail = nxt
			} else {
				ac.nodes[v].fail = 0
			}
			ac.nodes[v].out = append(ac.nodes[v].out, ac.nodes[ac.nodes[v].fail].out...)
			queue = append(queue, v)
		}
	}
	return ac
}

// FindAll returns all case-insensitive matches in text in linear time O(len(text) + matches).
func (ac *AhoCorasick) FindAll(text string) []ACMatch {
	if ac == nil || len(ac.nodes) <= 1 || text == "" {
		return nil
	}
	low := strings.ToLower(text)
	var matches []ACMatch
	cur := 0
	for bytePos, r := range low {
		for cur != 0 {
			if _, ok := ac.nodes[cur].next[r]; ok {
				break
			}
			cur = ac.nodes[cur].fail
		}
		if nxt, ok := ac.nodes[cur].next[r]; ok {
			cur = nxt
		}
		if len(ac.nodes[cur].out) > 0 {
			end := bytePos + len(string(r))
			for _, pid := range ac.nodes[cur].out {
				pat := ac.patterns[pid]
				start := max(0, end-len(pat))
				matches = append(matches, ACMatch{
					Pattern:    pat,
					PatternIdx: pid,
					Start:      start,
					End:        end,
				})
			}
		}
	}
	return matches
}

// ContainsAny reports the first matching phrase (if any).
func (ac *AhoCorasick) ContainsAny(text string) (string, bool) {
	if m := ac.FindAll(text); len(m) > 0 {
		return m[0].Pattern, true
	}
	return "", false
}

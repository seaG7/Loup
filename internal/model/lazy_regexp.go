package model

import (
	"regexp"
	"sync"
)

// LazyRegexp defers regexp.MustCompile until first use so short-lived CLI commands
// and sub-20ms agent hooks never pay package-init regex compilation overhead for
// analyzers they do not invoke.
type LazyRegexp struct {
	pattern string
	once    sync.Once
	re      *regexp.Regexp
}

// NewLazyRegexp declares a lazily compiled regular expression.
// The pattern is compiled once on first use via regexp.MustCompile.
func NewLazyRegexp(pattern string) *LazyRegexp {
	return &LazyRegexp{pattern: pattern}
}

// Regexp compiles the pattern if needed and returns the underlying *regexp.Regexp.
func (l *LazyRegexp) Regexp() *regexp.Regexp {
	l.once.Do(func() {
		l.re = regexp.MustCompile(l.pattern)
	})
	return l.re
}

func (l *LazyRegexp) String() string                        { return l.pattern }
func (l *LazyRegexp) Match(b []byte) bool                   { return l.Regexp().Match(b) }
func (l *LazyRegexp) MatchString(s string) bool             { return l.Regexp().MatchString(s) }
func (l *LazyRegexp) FindString(s string) string            { return l.Regexp().FindString(s) }
func (l *LazyRegexp) FindStringIndex(s string) []int        { return l.Regexp().FindStringIndex(s) }
func (l *LazyRegexp) FindStringSubmatch(s string) []string  { return l.Regexp().FindStringSubmatch(s) }
func (l *LazyRegexp) FindStringSubmatchIndex(s string) []int {
	return l.Regexp().FindStringSubmatchIndex(s)
}
func (l *LazyRegexp) FindAllString(s string, n int) []string {
	return l.Regexp().FindAllString(s, n)
}
func (l *LazyRegexp) FindAllStringIndex(s string, n int) [][]int {
	return l.Regexp().FindAllStringIndex(s, n)
}
func (l *LazyRegexp) FindAllStringSubmatch(s string, n int) [][]string {
	return l.Regexp().FindAllStringSubmatch(s, n)
}
func (l *LazyRegexp) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return l.Regexp().FindAllStringSubmatchIndex(s, n)
}
func (l *LazyRegexp) ReplaceAllString(src, repl string) string {
	return l.Regexp().ReplaceAllString(src, repl)
}
func (l *LazyRegexp) ReplaceAllStringFunc(src string, repl func(string) string) string {
	return l.Regexp().ReplaceAllStringFunc(src, repl)
}
func (l *LazyRegexp) Split(s string, n int) []string { return l.Regexp().Split(s, n) }

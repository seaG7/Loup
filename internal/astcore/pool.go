package astcore

import (
	"sync"

	gts "github.com/odvcencio/gotreesitter"
)

var (
	parserPools sync.Map // map[string]*sync.Pool -> *gts.Parser
)

func getParserPool(key string, lang *gts.Language) *sync.Pool {
	if p, ok := parserPools.Load(key); ok {
		return p.(*sync.Pool)
	}
	pool := &sync.Pool{
		New: func() any {
			return gts.NewParser(lang)
		},
	}
	actual, _ := parserPools.LoadOrStore(key, pool)
	return actual.(*sync.Pool)
}

// parsePooled parses src using a per-language pooled gotreesitter.Parser (zero per-file allocation,
// safe for concurrent worker pools, and supports languages requiring custom TokenSourceFactory).
func parsePooled(langKey string, tsLang *gts.Language, tokenFactory func([]byte, *gts.Language) gts.TokenSource, src []byte) (*gts.Tree, error) {
	pool := getParserPool(langKey, tsLang)
	p := pool.Get().(*gts.Parser)
	defer pool.Put(p)

	if tokenFactory != nil {
		ts := tokenFactory(src, tsLang)
		if ts != nil {
			return p.ParseWithTokenSource(src, ts)
		}
	}
	return p.Parse(src)
}

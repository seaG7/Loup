package astcore

import (
	"sync"

	gts "github.com/odvcencio/gotreesitter"
)

var (
	parserPools sync.Map // map[string]*sync.Pool -> *gts.Parser
	taggerPools sync.Map // map[string]*sync.Pool -> *gts.Tagger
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

func tagTreePooled(langKey string, tsLang *gts.Language, tagsQuery string, tree *gts.Tree) []gts.Tag {
	if tagsQuery == "" || tree == nil {
		return nil
	}
	var pool *sync.Pool
	if p, ok := taggerPools.Load(langKey); ok {
		pool = p.(*sync.Pool)
	} else {
		newPool := &sync.Pool{
			New: func() any {
				tg, err := gts.NewTagger(tsLang, tagsQuery)
				if err != nil {
					return nil
				}
				return tg
			},
		}
		actual, _ := taggerPools.LoadOrStore(langKey, newPool)
		pool = actual.(*sync.Pool)
	}
	raw := pool.Get()
	if raw == nil {
		return nil
	}
	tg := raw.(*gts.Tagger)
	defer pool.Put(tg)
	return tg.TagTree(tree)
}

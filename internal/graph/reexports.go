package graph

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// FileReExportsTarget reports whether `barrelFile` (e.g. a TS/JS `index.ts` barrel or Python `__init__.py`)
// transitively re-exports `targetFile` (within 2 hops along file import edges).
// Enables `internal/verify` to catch broken callers importing deleted/arity-changed symbols through barrels!
func (g *Graph) FileReExportsTarget(barrelFile, targetFile string) bool {
	if g == nil || barrelFile == "" || targetFile == "" {
		return false
	}
	bNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(barrelFile), "./"))
	tNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(targetFile), "./"))
	if bNorm == tNorm {
		return true
	}
	if !isBarrelOrInitPath(bNorm) {
		return false
	}
	startID, ok := g.FileNodeID(bNorm)
	if !ok {
		return false
	}
	targetID, ok := g.FileNodeID(tNorm)
	if !ok {
		return false
	}
	visited := map[uint32]bool{startID: true}
	frontier := []uint32{startID}
	for hop := 0; hop < 2 && len(frontier) > 0; hop++ {
		var next []uint32
		for _, cur := range frontier {
			for _, e := range g.OutEdges(cur, model.EdgeImports) {
				if e.To == targetID {
					return true
				}
				if visited[e.To] || int(e.To) >= len(g.Nodes) {
					continue
				}
				nd := g.Nodes[e.To]
				if nd.Kind == model.NodeFile && isBarrelOrInitPath(filepath.ToSlash(nd.File)) {
					visited[e.To] = true
					next = append(next, e.To)
				}
			}
		}
		frontier = next
	}
	return false
}

func isBarrelOrInitPath(norm string) bool {
	base := strings.ToLower(path.Base(norm))
	switch base {
	case "__init__.py", "index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs", "index.cjs", "index.mts", "index.cts":
		return true
	}
	return false
}

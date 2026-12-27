package docs

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// renderPPRNeighborContracts implements Aider-style PPR neighbor contract injection:
// reserves up to 20% of the file-skeleton budget to emit ONLY the referenced (or top exported)
// signatures + line ranges of the top 2-3 highest-PPR external neighbor files directly depended on
// by `shownPaths`, eliminating 2-3 follow-up Read tool calls per task.
func renderPPRNeighborContracts(
	b *strings.Builder,
	capChars int,
	g *graph.Graph,
	byFile map[string]*astcore.FileFacts,
	shownPaths []string,
	ppr map[string]float64,
) {
	if g == nil || len(shownPaths) == 0 || b.Len() >= capChars-80 {
		return
	}
	shownSet := make(map[string]bool, len(shownPaths))
	refNames := make(map[string]bool)
	for _, sp := range shownPaths {
		shownSet[sp] = true
		if ff := byFile[sp]; ff != nil {
			for _, ref := range ff.Refs {
				if ref.Name != "" {
					refNames[ref.Name] = true
				}
			}
		}
	}

	candSet := make(map[string]bool)
	for _, sp := range shownPaths {
		// Prefer verified symbol-level dependencies (`symFileOut`) first to avoid Go/C# package fan-out noise!
		symDeps := g.DirectSymbolDeps(sp)
		if len(symDeps) > 0 {
			for _, dep := range symDeps {
				if !shownSet[dep] && !astcore.IsTestFile(dep) {
					candSet[dep] = true
				}
			}
			continue
		}
		fid, ok := g.FileNodeID(sp)
		if !ok {
			continue
		}
		for _, e := range g.OutEdges(fid, 0) {
			if e.Kind != model.EdgeImports && e.Kind != model.EdgeTypeImports {
				continue
			}
			if int(e.To) >= len(g.Nodes) {
				continue
			}
			n := g.Nodes[e.To]
			if n.Kind == model.NodeFile && !shownSet[n.File] && !astcore.IsTestFile(n.File) {
				candSet[n.File] = true
			}
		}
	}
	if len(candSet) == 0 {
		return
	}

	type neighbor struct {
		file     *astcore.FileFacts
		pprScore float64
		refSyms  []astcore.SymbolDecl
	}
	var cands []neighbor
	for fp := range candSet {
		ff := byFile[fp]
		if ff == nil || len(ff.Symbols) == 0 {
			continue
		}
		var matched []astcore.SymbolDecl
		for _, s := range ff.Symbols {
			if !s.Exported {
				continue
			}
			leaf := s.Name
			if idx := strings.LastIndexByte(leaf, '.'); idx >= 0 {
				leaf = leaf[idx+1:]
			}
			if refNames[s.Name] || refNames[leaf] {
				matched = append(matched, s)
			}
		}
		// Require at least one referenced symbol — never emit arbitrary A-Z unreferenced neighbor symbols!
		if len(matched) == 0 {
			continue
		}
		chosen := matched
		if len(chosen) > 4 {
			chosen = chosen[:4]
		}
		sc := ppr[fp] + 0.1*float64(len(matched))
		cands = append(cands, neighbor{file: ff, pprScore: sc, refSyms: chosen})
	}
	if len(cands) == 0 {
		return
	}
	slices.SortFunc(cands, func(a, b neighbor) int {
		if c := cmp.Compare(b.pprScore, a.pprScore); c != 0 {
			return c
		}
		return cmp.Compare(a.file.Path, b.file.Path)
	})
	if len(cands) > 3 {
		cands = cands[:3]
	}

	b.WriteString("[Neighbor Contracts (PPR)]\n")
	for _, nb := range cands {
		if b.Len() >= capChars-60 {
			break
		}
		fmt.Fprintf(b, "- %s:\n", nb.file.Path)
		for _, s := range nb.refSyms {
			if b.Len() >= capChars-40 {
				break
			}
			sig := cmp.Or(s.Signature, s.Kind+" "+s.Name)
			if s.Name != "" && (strings.HasPrefix(sig, "interface{") || strings.HasPrefix(sig, "interface {") ||
				strings.HasPrefix(sig, "struct{") || strings.HasPrefix(sig, "struct {")) {
				sig = "type " + s.Name + " " + sig
			}
			if len(sig) > 100 {
				sig = truncateUTF8Doc(sig, 97) + "..."
			}
			if s.StartLine > 0 && s.EndLine >= s.StartLine {
				fmt.Fprintf(b, "    [L%d-%d] %s\n", s.StartLine, s.EndLine, sig)
			} else {
				fmt.Fprintf(b, "    %s\n", sig)
			}
		}
	}
}

package main

import (
	"path/filepath"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

// buildMapDiffOverlayGraphs constructs Head and Base diff graphs in O(Delta) using
// graph.NewHistoricalOverlayBuilder instead of calling full graph.Build twice on large repos.
func buildMapDiffOverlayGraphs(
	repoRoot string,
	parser astcore.Parser,
	baseFiles []*astcore.FileFacts,
	currentGraph *graph.Graph,
	headRef string,
	headOverlay map[string]*astcore.FileFacts,
	deletedInHead map[string]bool,
	baseOverlay map[string]*astcore.FileFacts,
	deletedInBase map[string]bool,
) (headFiles []*astcore.FileFacts, headGraph *graph.Graph, baseGraph *graph.Graph) {
	headFiles = baseFiles
	headGraph = currentGraph
	baseGraph = currentGraph

	applyFileOverlay := func(base []*astcore.FileFacts, overlay map[string]*astcore.FileFacts, drop map[string]bool) []*astcore.FileFacts {
		outFiles := make([]*astcore.FileFacts, 0, len(base)+len(overlay))
		emitted := make(map[string]bool, len(base))
		for _, f := range base {
			if f == nil {
				continue
			}
			np := filepath.ToSlash(f.Path)
			if drop[np] {
				continue
			}
			if of, ok := overlay[np]; ok {
				outFiles = append(outFiles, of)
				emitted[np] = true
			} else {
				outFiles = append(outFiles, f)
				emitted[np] = true
			}
		}
		for np, of := range overlay {
			if !emitted[np] {
				outFiles = append(outFiles, of)
			}
		}
		return outFiles
	}

	mapToOverlayArgs := func(overlay map[string]*astcore.FileFacts, drop map[string]bool) ([]*astcore.FileFacts, []string) {
		ov := make([]*astcore.FileFacts, 0, len(overlay))
		for _, f := range overlay {
			if f != nil {
				ov = append(ov, f)
			}
		}
		del := make([]string, 0, len(drop))
		for p := range drop {
			del = append(del, p)
		}
		return ov, del
	}

	if headRef != "" && (len(headOverlay) > 0 || len(deletedInHead) > 0) {
		headFiles = applyFileOverlay(baseFiles, headOverlay, deletedInHead)
		if currentGraph != nil {
			hb := graph.NewHistoricalOverlayBuilder(repoRoot, currentGraph, parser)
			ov, del := mapToOverlayArgs(headOverlay, deletedInHead)
			headGraph = hb.OverlayWithDeletes(ov, del)
		} else {
			headGraph = graph.Build(repoRoot, headFiles)
		}
	}
	if len(baseOverlay) > 0 || len(deletedInBase) > 0 {
		if headGraph != nil {
			hb := graph.NewHistoricalOverlayBuilder(repoRoot, headGraph, parser)
			ov, del := mapToOverlayArgs(baseOverlay, deletedInBase)
			baseGraph = hb.OverlayWithDeletes(ov, del)
		} else {
			baseOnlyFiles := applyFileOverlay(headFiles, baseOverlay, deletedInBase)
			baseGraph = graph.Build(repoRoot, baseOnlyFiles)
		}
	}
	return headFiles, headGraph, baseGraph
}

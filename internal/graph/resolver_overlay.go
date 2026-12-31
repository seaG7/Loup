package graph

import (
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// HistoricalOverlayBuilder caches manifest/path resolution once so rule backtesting can
// evaluate historical commits against each commit's ACTUAL parsed imports (not HEAD's graph!).
type HistoricalOverlayBuilder struct {
	base     *Graph
	resolver *depResolver
}

// NewHistoricalOverlayBuilder prepares a reusable overlay builder from a base Graph.
// Reuses base.resolver directly when non-nil (O(1) manifest reuse, exact language fidelity!).
func NewHistoricalOverlayBuilder(repoRoot string, base *Graph, parser astcore.Parser) *HistoricalOverlayBuilder {
	if base == nil {
		base = &Graph{
			SchemaVersion: model.CacheSchemaVersion,
			byCanonical:   make(map[string]uint32),
			byFile:        make(map[string]uint32),
		}
	}
	if res := base.ensureResolver(); res != nil {
		return &HistoricalOverlayBuilder{
			base:     base,
			resolver: res,
		}
	}
	if parser == nil {
		parser = astcore.NewParserWithRepo(repoRoot)
	}
	stubs := make([]*astcore.FileFacts, 0, len(base.byFile))
	for fp := range base.byFile {
		lang := astcore.LangGo
		if l, ok := parser.Supports(fp); ok {
			lang = l
		}
		stubs = append(stubs, &astcore.FileFacts{Path: fp, Lang: lang})
	}
	res := newDepResolver(repoRoot, stubs, base.byFile)
	return &HistoricalOverlayBuilder{
		base:     base,
		resolver: res,
	}
}

// Overlay returns a lightweight Graph copy where files in overrides replace their outgoing
// EdgeImports with imports resolved from each file's historical FileFacts.
func (hb *HistoricalOverlayBuilder) Overlay(overrides []*astcore.FileFacts) *Graph {
	return hb.OverlayWithDeletes(overrides, nil)
}

// OverlayWithDeletes replaces outgoing EdgeImports/EdgeTypeImports for overridden files AND strips
// outgoing import edges for files deleted in the historical commit so HEAD edges never cause false hits.
func (hb *HistoricalOverlayBuilder) OverlayWithDeletes(overrides []*astcore.FileFacts, deletedPaths []string) *Graph {
	if hb == nil || hb.base == nil || (len(overrides) == 0 && len(deletedPaths) == 0) {
		if hb != nil {
			return hb.base
		}
		return nil
	}
	g := &Graph{
		SchemaVersion:     hb.base.SchemaVersion,
		ModulePath:        hb.base.ModulePath,
		Nodes:             slices.Clone(hb.base.Nodes),
		byCanonical:       make(map[string]uint32, len(hb.base.byCanonical)+len(overrides)*2),
		byFile:            make(map[string]uint32, len(hb.base.byFile)+len(overrides)*2),
		domRes:            hb.base.ensureDomRes(),
		repoRoot:          hb.base.repoRoot,
		isNamespaceFanout: make(map[uint32]bool, len(hb.base.isNamespaceFanout)),
		barrelFiles:       make(map[uint32]bool, len(hb.base.barrelFiles)),
	}
	for k, v := range hb.base.barrelFiles {
		g.barrelFiles[k] = v
	}
	for k, v := range hb.base.isNamespaceFanout {
		g.isNamespaceFanout[k] = v
	}
	for k, v := range hb.base.byCanonical {
		g.byCanonical[k] = v
	}
	for k, v := range hb.base.byFile {
		g.byFile[k] = v
	}
	ensureFileNode := func(fp string) uint32 {
		if id, ok := g.byFile[fp]; ok {
			return id
		}
		dom := InferDomain(fp)
		if g.domRes != nil {
			dom, _ = g.domRes.resolve(fp)
		}
		id := g.addNode(model.Node{
			CanonicalID: "file:" + fp,
			Kind:        model.NodeFile,
			Name:        path.Base(fp),
			File:        fp,
			Domain:      dom,
		})
		g.byFile[fp] = id
		return id
	}

	overrideFrom := make(map[uint32]bool, len(overrides)+len(deletedPaths))
	deletedIDs := make(map[uint32]bool, len(deletedPaths))
	deletedSet := make(map[string]bool, len(deletedPaths))
	changedFileSet := make(map[string]bool, len(overrides)+len(deletedPaths))
	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		overrideFrom[ensureFileNode(hf.Path)] = true
		changedFileSet[hf.Path] = true
	}
	for _, dp := range deletedPaths {
		deletedSet[dp] = true
		changedFileSet[dp] = true
		if id, ok := g.byFile[dp]; ok {
			overrideFrom[id] = true
			deletedIDs[id] = true
			delete(g.byFile, dp)
			if int(id) < len(g.Nodes) {
				delete(g.byCanonical, g.Nodes[id].CanonicalID)
				// Tombstone deleted NodeFile (preserving indices for surviving edges) so DomainEdges/mapgen never emit ghost domains!
				g.Nodes[id] = model.Node{}
			}
		}
	}

	// Clone depResolver sharing immutable manifests, removing deleted files, and indexing newly added overrides!
	overlayRes := hb.resolver.cloneWithOverlay(g.byFile, overrides, deletedIDs)
	g.resolver = overlayRes

	g.Edges = make([]model.Edge, 0, len(hb.base.Edges)+len(overrides)*4)
	seen := make(map[edgeKey]bool, len(hb.base.Edges))
	for _, e := range hb.base.Edges {
		if deletedIDs[e.From] || deletedIDs[e.To] {
			continue
		}
		if (e.Kind == model.EdgeImports || e.Kind == model.EdgeTypeImports) && overrideFrom[e.From] {
			continue
		}
		g.Edges = append(g.Edges, e)
		seen[edgeKey{from: e.From, to: e.To, kind: e.Kind}] = true
	}

	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		fromID := ensureFileNode(hf.Path)
		for _, imp := range hf.Imports {
			edgeKind := model.EdgeImports
			if imp.TypeOnly {
				edgeKind = model.EdgeTypeImports
			}
			targets, conf := overlayRes.resolve(hf.Path, hf.Lang, imp.Target)
			if len(targets) == 0 {
				if synth := hb.syntheticHistoricalTarget(hf.Path, hf.Lang, imp.Target); synth != "" {
					targets = []uint32{ensureFileNode(synth)}
					conf = model.ConfAST
				}
			}
			for _, toID := range targets {
				if toID == fromID {
					continue
				}
				ek := edgeKey{from: fromID, to: toID, kind: edgeKind}
				if seen[ek] {
					continue
				}
				seen[ek] = true
				g.Edges = append(g.Edges, model.Edge{From: fromID, To: toID, Kind: edgeKind, Confidence: conf})
			}
		}
	}
	// Preserve unchanged symbol-level edges (symFileOut, symFileIn, symCallers) without mutating hb.base!
	if len(hb.base.symFileOut) > 0 {
		g.symFileOut = make(map[uint32]map[uint32]float64, len(hb.base.symFileOut))
		for fromID, outs := range hb.base.symFileOut {
			if overrideFrom[fromID] {
				continue
			}
			for toID, w := range outs {
				if deletedIDs[toID] {
					continue
				}
				if g.symFileOut[fromID] == nil {
					g.symFileOut[fromID] = make(map[uint32]float64, len(outs))
				}
				g.symFileOut[fromID][toID] = w
			}
		}
	}
	if len(hb.base.symFileIn) > 0 {
		g.symFileIn = make(map[uint32][]uint32, len(hb.base.symFileIn))
		for toID, ins := range hb.base.symFileIn {
			if deletedIDs[toID] {
				continue
			}
			for _, fromID := range ins {
				if !overrideFrom[fromID] {
					g.symFileIn[toID] = append(g.symFileIn[toID], fromID)
				}
			}
		}
	}
	if len(hb.base.symCallers) > 0 {
		g.symCallers = make(map[string][]SymbolCaller, len(hb.base.symCallers))
		for symKey, callers := range hb.base.symCallers {
			defFile, _, _ := strings.Cut(symKey, "#")
			if deletedSet[defFile] {
				continue
			}
			var kept []SymbolCaller
			for _, sc := range callers {
				if !changedFileSet[sc.CallerFile] {
					kept = append(kept, sc)
				}
			}
			if len(kept) > 0 {
				g.symCallers[symKey] = kept
			}
		}
	}
	g.buildCSR()
	return g
}

func (hb *HistoricalOverlayBuilder) syntheticHistoricalTarget(fromFile string, lang astcore.Language, target string) string {
	if target == "" {
		return ""
	}
	if lang == astcore.LangGo {
		for _, m := range hb.resolver.goModules {
			if after, ok := strings.CutPrefix(target, m.modPath+"/"); ok {
				relDir := after
				if m.dir != "" {
					relDir = path.Join(m.dir, after)
				}
				return path.Clean(relDir) + "/historical.go"
			}
		}
	}
	if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
		rel := path.Clean(path.Join(path.Dir(fromFile), target))
		if !strings.HasPrefix(rel, "..") && rel != "." {
			return rel
		}
	}
	return ""
}

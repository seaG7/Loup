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
func NewHistoricalOverlayBuilder(repoRoot string, base *Graph, parser astcore.Parser) *HistoricalOverlayBuilder {
	if base == nil {
		base = &Graph{
			SchemaVersion: model.CacheSchemaVersion,
			byCanonical:   make(map[string]uint32),
			byFile:        make(map[string]uint32),
		}
	}
	stubs := make([]*astcore.FileFacts, 0, len(base.byFile))
	for fp := range base.byFile {
		lang := astcore.LangGo
		if parser != nil {
			if l, ok := parser.Supports(fp); ok {
				lang = l
			}
		}
		stubs = append(stubs, &astcore.FileFacts{Path: fp, Lang: lang})
	}
	return &HistoricalOverlayBuilder{
		base:     base,
		resolver: newDepResolver(repoRoot, stubs, base.byFile),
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
		SchemaVersion: hb.base.SchemaVersion,
		ModulePath:    hb.base.ModulePath,
		Nodes:         slices.Clone(hb.base.Nodes),
		byCanonical:   make(map[string]uint32, len(hb.base.byCanonical)+len(overrides)*2),
		byFile:        make(map[string]uint32, len(hb.base.byFile)+len(overrides)*2),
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
		id := g.addNode(model.Node{
			CanonicalID: "file:" + fp,
			Kind:        model.NodeFile,
			Name:        path.Base(fp),
			File:        fp,
			Domain:      InferDomain(fp),
		})
		g.byFile[fp] = id
		return id
	}

	overrideFrom := make(map[uint32]bool, len(overrides)+len(deletedPaths))
	for _, hf := range overrides {
		if hf == nil {
			continue
		}
		overrideFrom[ensureFileNode(hf.Path)] = true
	}
	for _, dp := range deletedPaths {
		if id, ok := g.byFile[dp]; ok {
			overrideFrom[id] = true
		}
	}

	g.Edges = make([]model.Edge, 0, len(hb.base.Edges)+len(overrides)*4)
	seen := make(map[edgeKey]bool, len(hb.base.Edges))
	for _, e := range hb.base.Edges {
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
			targets, conf := hb.resolver.resolve(hf.Path, hf.Lang, imp.Target)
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

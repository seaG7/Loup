package graph

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

type domainResolver struct {
	topo config.WorkspaceTopology
}

func newDomainResolver(repoRoot string) *domainResolver {
	if strings.TrimSpace(repoRoot) == "" {
		return &domainResolver{}
	}
	return &domainResolver{topo: config.DiscoverWorkspace(repoRoot)}
}

// resolve returns (domain, isExplicitManifestDomain) for a POSIX repo-relative file path.
func (dr *domainResolver) resolve(relPath string) (string, bool) {
	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	if dr != nil {
		if len(dr.topo.Units) == 1 && dr.topo.PrimaryRoot != "" {
			if after, cut := strings.CutPrefix(norm, dr.topo.PrimaryRoot+"/"); cut && after != "" {
				return InferDomain(after), false
			}
		}
		if len(dr.topo.Units) >= 2 {
			if u, ok := dr.topo.UnitForPath(norm); ok && u.Root != "" {
				firstSeg := u.Root
				if idx := strings.IndexByte(firstSeg, '/'); idx > 0 {
					firstSeg = firstSeg[:idx]
				}
				switch firstSeg {
				case "apps", "packages", "services", "libs", "crates":
				default:
					if after, cut := strings.CutPrefix(norm, u.Root+"/"); cut && after != "" {
						sub := InferDomain(after)
						if sub == "" || sub == "root" {
							return u.Root, false
						}
						return u.Root + "/" + sub, false
					}
					return u.Root, false
				}
			}
		}
	}
	return InferDomain(norm), false
}

// FileDomain returns the graph's resolved (PrimaryRoot / adaptively split) domain for relPath,
// falling back to the graph's domainResolver or InferDomain when the file is not present in the graph.
func (g *Graph) FileDomain(relPath string) string {
	norm := strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if g != nil {
		if fid, ok := g.FileNodeID(norm); ok && int(fid) < len(g.Nodes) && g.Nodes[fid].Domain != "" {
			return g.Nodes[fid].Domain
		}
		if dr := g.ensureDomRes(); dr != nil {
			d, _ := dr.resolve(norm)
			return d
		}
	}
	return InferDomain(norm)
}

// DomainCentrality computes scale-fair centrality (max + 0.25*mean file centrality + 0.5*incoming cross-domain weight)
// so a bloated 200-file leaf domain never outranks a compact core library!
func (g *Graph) DomainCentrality() map[string]float64 {
	out := make(map[string]float64)
	if g == nil {
		return out
	}
	fileScores := g.FileCentrality()
	maxByDom := make(map[string]float64)
	sumByDom := make(map[string]float64)
	cntByDom := make(map[string]int)
	for file, sc := range fileScores {
		dom := g.FileDomain(file)
		if sc > maxByDom[dom] {
			maxByDom[dom] = sc
		}
		sumByDom[dom] += sc
		cntByDom[dom]++
	}
	for dom, cnt := range cntByDom {
		out[dom] = maxByDom[dom] + 0.25*(sumByDom[dom]/float64(cnt))
	}
	_, domEdges := g.DomainEdges()
	for pair, w := range domEdges {
		out[pair[1]] += 0.5 * float64(w)
	}
	return out
}

// RankedBlastRadius returns SymbolBlastRadius sorted by FileCentrality descending (tie-break by path).
func (g *Graph) RankedBlastRadius(changedFiles []string, maxHops int) []string {
	br := g.SymbolBlastRadius(changedFiles, maxHops)
	if len(br) <= 1 {
		return br
	}
	cent := g.FileCentrality()
	slices.SortFunc(br, func(a, b string) int {
		if c := cmp.Compare(cent[b], cent[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return br
}

// InferDomain maps a POSIX relative file path to its logical domain name across all repo layouts.
func InferDomain(relPath string) string {
	relPath = filepath.ToSlash(relPath)
	parts := strings.Split(relPath, "/")
	if len(parts) <= 1 {
		return "root"
	}
	// Java/Kotlin/Scala Maven/Gradle standard & multi-module layout:
	// [module/]src/{main,test}/{java,kotlin,scala}/[com/org/io/<company>/]<domain>/...
	srcIdx := -1
	if len(parts) >= 5 && parts[0] == "src" && (parts[1] == "main" || parts[1] == "test") {
		srcIdx = 0
	} else if len(parts) >= 6 && parts[1] == "src" && (parts[2] == "main" || parts[2] == "test") {
		srcIdx = 1
	}
	if srcIdx >= 0 {
		langDir := strings.ToLower(parts[srcIdx+2])
		if langDir == "java" || langDir == "kotlin" || langDir == "scala" {
			idx := srcIdx + 3
			switch strings.ToLower(parts[idx]) {
			case "com", "org", "io", "net", "dev", "edu", "gov", "me", "co":
				if idx+2 < len(parts)-1 {
					idx += 2
				} else if idx+1 < len(parts)-1 {
					idx++
				}
			}
			if idx < len(parts)-1 {
				if srcIdx == 1 {
					return parts[0] + "/" + parts[idx]
				}
				return parts[idx]
			}
		}
		return parts[srcIdx+2] + "/" + parts[srcIdx+3]
	}
	// Unity layout:
	//   - Assets/(Scripts|_Project|Code|Game|Runtime|Editor|Features)/<domain>/... -> Assets/<domain>
	if parts[0] == "Assets" && len(parts) >= 3 {
		sub := strings.ToLower(parts[1])
		if sub == "assets" && len(parts) >= 5 && strings.ToLower(parts[2]) == "features" {
			return "Assets/" + parts[3]
		}
		if (sub == "scripts" || sub == "_project" || sub == "code" || sub == "game" || sub == "runtime" || sub == "editor" || sub == "features") && len(parts) >= 4 {
			return "Assets/" + parts[2]
		}
		return "Assets/" + parts[1]
	}
	// Unreal layout: Source/<Module>/<domain>/...
	if parts[0] == "Source" && len(parts) >= 4 {
		return parts[1] + "/" + parts[2]
	}
	switch parts[0] {
	case "internal", "pkg", "cmd", "src", "packages", "services", "apps", "eval",
		"crates", "libs", "lib", "backend", "frontend", "modules", "components":
		if len(parts) >= 3 {
			return parts[0] + "/" + parts[1]
		}
		return parts[0]
	default:
		return parts[0]
	}
}

func readGoModulePath(repoRoot string) string {
	data, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return ""
	}
	return modfile.ModulePath(data)
}

// computeAdaptiveDomains refines domains that exceed >35 production files by descending one
// meaningful directory segment (stripping noise segments src/lib/app/features/modules) when >=3 files share it.
// Explicit manifest domains (such as Unity `.asmdef` assemblies) are preserved intact!
func computeAdaptiveDomains(files []*astcore.FileFacts, dr *domainResolver) map[string]string {
	out := make(map[string]string, len(files))
	explicitDom := make(map[string]bool)
	domProdCount := make(map[string]int)
	for _, f := range files {
		if f == nil {
			continue
		}
		d, isExplicit := dr.resolve(f.Path)
		out[f.Path] = d
		if isExplicit {
			explicitDom[d] = true
		}
		if !astcore.IsTestFile(f.Path) {
			domProdCount[d]++
		}
	}
	oversized := make(map[string]bool)
	pkgExpand := make(map[string]bool)
	for d, cnt := range domProdCount {
		if explicitDom[d] {
			continue
		}
		if cnt > 35 {
			oversized[d] = true
			continue
		}
		// Adaptively expand `src/<pkg>/*` (Python/TS) and `internal/<pkg>/*` (Go) once a single package
		// exceeds 10 production files and contains >=2 non-trivial subpackages, avoiding a 1-box collapse.
		if cnt > 10 && (strings.HasPrefix(d, "src/") || strings.HasPrefix(d, "internal/")) && strings.Count(d, "/") == 1 {
			pkgExpand[d] = true
		}
	}
	if len(oversized) == 0 && len(pkgExpand) == 0 {
		return out
	}
	subCandidate := func(fp, baseDom string) string {
		rel := strings.TrimPrefix(filepath.ToSlash(fp), baseDom+"/")
		if rel == fp {
			return ""
		}
		parts := strings.Split(rel, "/")
		if len(parts) <= 1 {
			return ""
		}
		idx := 0
		for idx < len(parts)-1 {
			seg := strings.ToLower(parts[idx])
			if seg == "src" || seg == "lib" || seg == "app" || seg == "features" || seg == "modules" ||
				seg == "scripts" || seg == "_project" || seg == "runtime" {
				idx++
				continue
			}
			break
		}
		if idx < len(parts)-1 && parts[idx] != "" {
			return baseDom + "/" + parts[idx]
		}
		return ""
	}
	subCounts := make(map[string]int)
	subGroupsByBase := make(map[string]map[string]int)
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		base := out[f.Path]
		if !oversized[base] && !pkgExpand[base] {
			continue
		}
		if sub := subCandidate(f.Path, base); sub != "" {
			subCounts[sub]++
			if pkgExpand[base] {
				if subGroupsByBase[base] == nil {
					subGroupsByBase[base] = make(map[string]int)
				}
				subGroupsByBase[base][sub]++
			}
		}
	}
	// Only activate pkgExpand when the package genuinely has >=2 subpackages with >=2 production files each.
	activePkgExpand := make(map[string]bool)
	for base, subs := range subGroupsByBase {
		qualifying := 0
		for _, c := range subs {
			if c >= 2 {
				qualifying++
			}
		}
		if qualifying >= 2 {
			activePkgExpand[base] = true
		}
	}
	for _, f := range files {
		if f == nil {
			continue
		}
		base := out[f.Path]
		if !oversized[base] && !activePkgExpand[base] {
			continue
		}
		minFiles := 3
		if activePkgExpand[base] && !oversized[base] {
			minFiles = 2
		}
		if sub := subCandidate(f.Path, base); sub != "" && subCounts[sub] >= minFiles {
			out[f.Path] = sub
		}
	}
	return out
}

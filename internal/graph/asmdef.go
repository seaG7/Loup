package graph

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/config"
)

type asmdefEntry struct {
	dir           string // POSIX repo-relative directory containing the .asmdef file
	name          string // Assembly name (e.g. "SampleGame.Core", "SampleGame.Match", "SampleGame.World")
	rootNamespace string
	references    []string
}

type domainResolver struct {
	topo    config.WorkspaceTopology
	asmdefs []asmdefEntry // sorted longest dir first (nearest enclosing .asmdef wins)
}

func newDomainResolver(repoRoot string) *domainResolver {
	if strings.TrimSpace(repoRoot) == "" {
		return &domainResolver{}
	}
	topo := config.DiscoverWorkspace(repoRoot)
	var asmdefs []asmdefEntry
	for _, u := range topo.Units {
		if u.Kind == config.ArchetypeUnity {
			asmdefs = append(asmdefs, discoverUnityAsmdefs(repoRoot, u.Root)...)
		}
	}
	slices.SortFunc(asmdefs, func(a, b asmdefEntry) int {
		if c := cmp.Compare(len(b.dir), len(a.dir)); c != 0 {
			return c
		}
		return cmp.Compare(a.dir, b.dir)
	})
	return &domainResolver{topo: topo, asmdefs: asmdefs}
}

// resolve returns (domain, isExplicitManifestDomain) for a POSIX repo-relative file path.
func (dr *domainResolver) resolve(relPath string) (string, bool) {
	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	if dr != nil {
		// 1. Nearest enclosing Unity .asmdef wins (exact Unity compiler assembly boundary!)
		for _, a := range dr.asmdefs {
			if norm == a.dir || strings.HasPrefix(norm, a.dir+"/") {
				return a.name, true
			}
		}
		// 2. Strip nested PrimaryRoot prefix ONLY when a single nested project governs the repo
		//    (e.g. `SampleGame/UnityProject/` or `src/MyApp/`), preserving standard monorepo
		//    `apps/*` / `packages/*` / `services/*` domain layouts!
		if len(dr.topo.Units) == 1 && dr.topo.PrimaryRoot != "" {
			if after, cut := strings.CutPrefix(norm, dr.topo.PrimaryRoot+"/"); cut && after != "" {
				return InferDomain(after), false
			}
		}
	}
	return InferDomain(norm), false
}

// discoverUnityAsmdefs finds Unity `.asmdef` manifests under `<unityRoot>/Assets`
// (symlink-safe, depth <= 8, maxDirs = 512, skipping Plugins/TextMesh Pro/cache dirs).
func discoverUnityAsmdefs(repoRoot, unityRoot string) []asmdefEntry {
	assetsRel := "Assets"
	if unityRoot != "" {
		assetsRel = unityRoot + "/Assets"
	}
	assetsAbs := filepath.Join(repoRoot, filepath.FromSlash(assetsRel))
	if fi, err := os.Lstat(assetsAbs); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}

	type qItem struct {
		rel   string
		depth int
	}
	q := []qItem{{rel: assetsRel, depth: 0}}
	visited := 0
	const maxDirs = 512
	const maxDepth = 8
	var out []asmdefEntry

	for len(q) > 0 && visited < maxDirs {
		cur := q[0]
		q = q[1:]
		visited++

		absDir := filepath.Join(repoRoot, filepath.FromSlash(cur.rel))
		entries, err := os.ReadDir(absDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !e.IsDir() {
				if strings.HasSuffix(strings.ToLower(name), ".asmdef") {
					if raw, rErr := os.ReadFile(filepath.Join(absDir, name)); rErr == nil && len(raw) > 0 && len(raw) <= 128*1024 {
						var parsed struct {
							Name          string   `json:"name"`
							RootNamespace string   `json:"rootNamespace"`
							References    []string `json:"references"`
						}
						if json.Unmarshal(raw, &parsed) == nil && strings.TrimSpace(parsed.Name) != "" {
							out = append(out, asmdefEntry{
								dir:           cur.rel,
								name:          strings.TrimSpace(parsed.Name),
								rootNamespace: strings.TrimSpace(parsed.RootNamespace),
								references:    parsed.References,
							})
						}
					}
				}
				continue
			}
			if cur.depth >= maxDepth {
				continue
			}
			low := strings.ToLower(name)
			if config.IsEngineCacheDirName(name) || low == "plugins" || low == "textmesh pro" || low == "streamingassets" || low == "resources" {
				continue
			}
			q = append(q, qItem{rel: cur.rel + "/" + name, depth: cur.depth + 1})
		}
	}
	return out
}

package graph

import (
	"cmp"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/seaG7/Loup/internal/config"
)

type asmdefEntry struct {
	dir            string // POSIX repo-relative directory containing the .asmdef or .asmref file
	name           string // Resolved assembly name (e.g. "SampleGame.Core", "SampleGame.Match", "SampleGame.World")
	guid           string // Lowercase Unity .asmdef.meta GUID (empty for .asmref)
	rootNamespace  string
	references     []string // Resolved assembly names (GUID:<hex> mapped to target assembly name!)
	autoReferenced bool
	isAsmRef       bool
}

type domainResolver struct {
	topo          config.WorkspaceTopology
	asmdefs       []asmdefEntry              // sorted longest dir first (nearest enclosing .asmdef/.asmref wins)
	asmDirExact   map[string]string          // POSIX dir -> resolved assembly name ("" for unresolved GUID)
	asmRootNS     map[string]string          // assemblyName -> .asmdef rootNamespace
	asmRefsBy     map[string]map[string]bool // assemblyName -> set of directly referenced assembly names
	asmAutoRefOff map[string]bool            // assemblyName -> true when autoReferenced == false
	asmMu         sync.RWMutex
	asmByFile     map[string]string // memoized relPath -> assemblyName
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
	// Resolve GUID:<hex> references across all discovered .asmdef and .asmref entries!
	guidToName := make(map[string]string, len(asmdefs))
	for _, a := range asmdefs {
		if !a.isAsmRef && a.guid != "" && a.name != "" {
			guidToName[a.guid] = a.name
		}
	}
	resolveRefName := func(raw string) string {
		s := strings.TrimSpace(raw)
		if after, ok := strings.CutPrefix(s, "GUID:"); ok {
			if resolved, found := guidToName[strings.ToLower(strings.TrimSpace(after))]; found {
				return resolved
			}
			return s
		}
		if after, ok := strings.CutPrefix(s, "guid:"); ok {
			if resolved, found := guidToName[strings.ToLower(strings.TrimSpace(after))]; found {
				return resolved
			}
			return s
		}
		return s
	}
	asmRefsBy := make(map[string]map[string]bool, len(asmdefs))
	asmRootNS := make(map[string]string, len(asmdefs))
	asmAutoRefOff := make(map[string]bool)
	for i := range asmdefs {
		if asmdefs[i].isAsmRef {
			asmdefs[i].name = resolveRefName(asmdefs[i].name)
			continue
		}
		if asmdefs[i].rootNamespace != "" {
			asmRootNS[asmdefs[i].name] = asmdefs[i].rootNamespace
		}
		if !asmdefs[i].autoReferenced {
			asmAutoRefOff[asmdefs[i].name] = true
		}
		resolved := make([]string, 0, len(asmdefs[i].references))
		refSet := asmRefsBy[asmdefs[i].name]
		if refSet == nil {
			refSet = make(map[string]bool, len(asmdefs[i].references))
			asmRefsBy[asmdefs[i].name] = refSet
		}
		for _, r := range asmdefs[i].references {
			rn := resolveRefName(r)
			if rn != "" {
				resolved = append(resolved, rn)
				refSet[rn] = true
			}
		}
		asmdefs[i].references = resolved
	}
	slices.SortFunc(asmdefs, func(a, b asmdefEntry) int {
		if c := cmp.Compare(len(b.dir), len(a.dir)); c != 0 {
			return c
		}
		return cmp.Compare(a.dir, b.dir)
	})
	asmDirExact := make(map[string]string, len(asmdefs))
	for _, a := range asmdefs {
		if _, exists := asmDirExact[a.dir]; exists {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(a.name), "GUID:") {
			asmDirExact[a.dir] = ""
		} else {
			asmDirExact[a.dir] = a.name
		}
	}
	return &domainResolver{
		topo:          topo,
		asmdefs:       asmdefs,
		asmDirExact:   asmDirExact,
		asmRootNS:     asmRootNS,
		asmRefsBy:     asmRefsBy,
		asmAutoRefOff: asmAutoRefOff,
		asmByFile:     make(map[string]string),
	}
}

// rootNamespaceForFile returns the enclosing Unity `.asmdef`'s `rootNamespace` (if declared).
func (dr *domainResolver) rootNamespaceForFile(relPath string) string {
	if dr == nil || len(dr.asmRootNS) == 0 {
		return ""
	}
	if asm := dr.assemblyForFile(relPath); asm != "" {
		return dr.asmRootNS[asm]
	}
	return ""
}

func (dr *domainResolver) lookupAsmByNormalized(norm string) string {
	if len(dr.asmDirExact) == 0 {
		for _, a := range dr.asmdefs {
			if norm == a.dir || strings.HasPrefix(norm, a.dir+"/") {
				if strings.HasPrefix(strings.ToUpper(a.name), "GUID:") {
					return ""
				}
				return a.name
			}
		}
		return ""
	}
	cur := norm
	for {
		if name, ok := dr.asmDirExact[cur]; ok {
			return name
		}
		next := path.Dir(cur)
		if next == cur || next == "." || next == "/" || next == "" {
			break
		}
		cur = next
	}
	return ""
}

// assemblyForFile returns the enclosing Unity assembly name for relPath ("" if none / default Assembly-CSharp).
func (dr *domainResolver) assemblyForFile(relPath string) string {
	if dr == nil || len(dr.asmdefs) == 0 {
		return ""
	}
	dr.asmMu.RLock()
	if cached, ok := dr.asmByFile[relPath]; ok {
		dr.asmMu.RUnlock()
		return cached
	}
	dr.asmMu.RUnlock()

	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	res := dr.lookupAsmByNormalized(norm)

	dr.asmMu.Lock()
	if dr.asmByFile == nil {
		dr.asmByFile = make(map[string]string)
	}
	dr.asmByFile[relPath] = res
	dr.asmMu.Unlock()
	return res
}

// asmNamesReachable checks Unity .asmdef one-way reachability between two pre-resolved assembly names.
func (dr *domainResolver) asmNamesReachable(fromAsm, toAsm string) bool {
	if fromAsm == toAsm {
		return true
	}
	if fromAsm == "" {
		return !dr.asmAutoRefOff[toAsm]
	}
	if toAsm == "" {
		return false
	}
	return dr.asmRefsBy[fromAsm][toAsm]
}

// asmReachable enforces Unity .asmdef one-way compiler reachability between C# files:
//   - same assembly (or both default Assembly-CSharp) -> true
//   - default Assembly-CSharp (fromAsm == "") -> true unless target sets `autoReferenced: false`
//   - explicit .asmdef -> Assembly-CSharp (toAsm == "") -> false (impossible in Unity C#!)
//   - explicit .asmdef -> explicit .asmdef -> true iff directly listed in `references`!
func (dr *domainResolver) asmReachable(fromFile, toFile string) bool {
	if dr == nil || len(dr.asmdefs) == 0 {
		return true
	}
	return dr.asmNamesReachable(dr.assemblyForFile(fromFile), dr.assemblyForFile(toFile))
}

// resolve returns (domain, isExplicitManifestDomain) for a POSIX repo-relative file path.
func (dr *domainResolver) resolve(relPath string) (string, bool) {
	norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	if dr != nil {
		// 1. Nearest enclosing Unity .asmdef/.asmref wins (exact Unity compiler assembly boundary!)
		if len(dr.asmdefs) > 0 {
			if asm := dr.assemblyForFile(relPath); asm != "" {
				return asm, true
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
		// 3. Mixed multi-unit monorepos (e.g. `server/match/match.go` + `tools/sim/Engine.cs` + `client/` Unity):
		//    derive per-unit domains while keeping standard `apps/*`/`packages/*`/`services/*` layouts unchanged!
		if len(dr.topo.Units) >= 2 {
			if u, ok := dr.topo.UnitForPath(norm); ok && u.Root != "" {
				firstSeg := u.Root
				if idx := strings.IndexByte(firstSeg, '/'); idx > 0 {
					firstSeg = firstSeg[:idx]
				}
				switch firstSeg {
				case "apps", "packages", "services", "libs", "crates":
					// Preserve canonical `apps/<app>`, `packages/<pkg>`, `services/<svc>` domain names!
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

// discoverUnityAsmdefs finds Unity `.asmdef` (plus sibling `.asmdef.meta` GUIDs) and `.asmref` manifests
// under `<unityRoot>/Assets` and local `<unityRoot>/Packages/com.*` (symlink-safe, depth <= 8, maxDirs = 512).
func discoverUnityAsmdefs(repoRoot, unityRoot string) []asmdefEntry {
	var scanRoots []string
	assetsRel := "Assets"
	pkgsRel := "Packages"
	if unityRoot != "" {
		assetsRel = unityRoot + "/Assets"
		pkgsRel = unityRoot + "/Packages"
	}
	scanRoots = append(scanRoots, assetsRel)
	// Also discover local studio packages under `<unityRoot>/Packages/*` that contain `.asmdef`!
	pkgsAbs := filepath.Join(repoRoot, filepath.FromSlash(pkgsRel))
	if entries, err := os.ReadDir(pkgsAbs); err == nil {
		for _, e := range entries {
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 && !strings.HasPrefix(e.Name(), ".") {
				scanRoots = append(scanRoots, pkgsRel+"/"+e.Name())
			}
		}
	}

	type qItem struct {
		rel   string
		depth int
	}
	var q []qItem
	for _, sr := range scanRoots {
		abs := filepath.Join(repoRoot, filepath.FromSlash(sr))
		if fi, err := os.Lstat(abs); err == nil && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
			q = append(q, qItem{rel: sr, depth: 0})
		}
	}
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
				lowName := strings.ToLower(name)
				if strings.HasSuffix(lowName, ".asmdef") {
					full := filepath.Join(absDir, name)
					if raw, rErr := os.ReadFile(full); rErr == nil && len(raw) > 0 && len(raw) <= 128*1024 {
						var parsed struct {
							Name           string   `json:"name"`
							RootNamespace  string   `json:"rootNamespace"`
							References     []string `json:"references"`
							AutoReferenced *bool    `json:"autoReferenced"`
						}
						if json.Unmarshal(raw, &parsed) == nil && strings.TrimSpace(parsed.Name) != "" {
							autoRef := true
							if parsed.AutoReferenced != nil {
								autoRef = *parsed.AutoReferenced
							}
							out = append(out, asmdefEntry{
								dir:            cur.rel,
								name:           strings.TrimSpace(parsed.Name),
								guid:           readUnityMetaGUID(full + ".meta"),
								rootNamespace:  strings.TrimSpace(parsed.RootNamespace),
								references:     parsed.References,
								autoReferenced: autoRef,
							})
						}
					}
				} else if strings.HasSuffix(lowName, ".asmref") {
					full := filepath.Join(absDir, name)
					if raw, rErr := os.ReadFile(full); rErr == nil && len(raw) > 0 && len(raw) <= 64*1024 {
						var parsed struct {
							Reference string `json:"reference"`
						}
						if json.Unmarshal(raw, &parsed) == nil && strings.TrimSpace(parsed.Reference) != "" {
							out = append(out, asmdefEntry{
								dir:      cur.rel,
								name:     strings.TrimSpace(parsed.Reference),
								isAsmRef: true,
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
			if config.IsEngineCacheDirName(name) || isUnityArtOrAssetDir(low, cur.rel) {
				continue
			}
			q = append(q, qItem{rel: cur.rel + "/" + name, depth: cur.depth + 1})
		}
	}
	return out
}

func isUnityArtOrAssetDir(low, parentRel string) bool {
	// Pure binary/media asset folders that never host C# `.asmdef` code assemblies.
	switch low {
	case "plugins", "textmesh pro", "streamingassets", "resources", "thirdparty",
		"art", "sounds", "music", "sfx", "textures", "materials", "models", "meshes",
		"prefabs", "scenes", "shaders", "sprites", "fonts", "videos",
		"lightmaps", "gizmos", "icons", "ui_art":
		return true
	case "audio", "animations", "anim", "vfx", "fx", "particles", "terrain", "lighting", "localization", "addressables":
		// Preserve code-subsystem folders nested under `Scripts`/`Code`/`Src`/`Runtime`/`Editor`!
		lp := "/" + strings.ToLower(parentRel) + "/"
		for _, codeSeg := range []string{"/scripts/", "/code/", "/src/", "/runtime/", "/editor/"} {
			if strings.Contains(lp, codeSeg) {
				return false
			}
		}
		return true
	}
	return false
}

func readUnityMetaGUID(metaPath string) string {
	raw, err := os.ReadFile(metaPath)
	if err != nil || len(raw) == 0 || len(raw) > 16*1024 {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(t, "guid:"); ok {
			return strings.ToLower(strings.TrimSpace(after))
		}
	}
	return ""
}

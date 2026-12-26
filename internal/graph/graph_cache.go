package graph

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

const (
	// GraphCacheFileName stores the persisted pre-AttachDocs CSR Graph IR (`<git-dir>/loup/graph.cbor.zst`).
	GraphCacheFileName      = "graph.cbor.zst"
	graphLockFileName       = "graph.lock"
	graphLockStale          = 5 * time.Second
	GraphCacheSchemaVersion = 1
)

type graphCachePayload struct {
	SchemaVersion     int                         `cbor:"1,keyasint"`
	CacheSchemaVer    int                         `cbor:"2,keyasint"`
	Fingerprint       string                      `cbor:"3,keyasint"`
	ModulePath        string                      `cbor:"4,keyasint,omitempty"`
	Nodes             []model.Node                `cbor:"5,keyasint"`
	Edges             []model.Edge                `cbor:"6,keyasint"`
	SymCallers        map[string][]SymbolCaller   `cbor:"7,keyasint,omitempty"`
	SymFileOut        map[uint32]map[uint32]float64 `cbor:"8,keyasint,omitempty"`
	SymFileIn         map[uint32][]uint32         `cbor:"9,keyasint,omitempty"`
	SymTestFileIn     map[uint32][]uint32         `cbor:"10,keyasint,omitempty"`
	IsNamespaceFanout map[uint32]bool             `cbor:"11,keyasint,omitempty"`
	BarrelFiles       map[uint32]bool             `cbor:"12,keyasint,omitempty"`
}

// ComputeGraphFingerprint computes a deterministic, fail-closed fingerprint over EVERY input
// consumed by `graph.Build(repoRoot, files)`:
//   - schema version + custom parser spec hash + HEAD SHA (for SCIP staleness)
//   - all manifests read by resolver/domainResolver (go.work, go.mod, tsconfig*/jsconfig,
//     pnpm-workspace.yaml, package.json, pyproject.toml, Cargo.toml, Unity .asmdef/.asmref/.asmdef.meta)
//   - SCIP files (.loup/index.scip, index.scip, .loup/scip/*.scip) + .sha sidecars
//   - loup.toml domain/exclude config + workspace topology
//   - every FileFacts' structural graph inputs (Path, Lang, Imports, Symbols, Refs, Routes, Tables, Implements/Extends)
//
// Because pure function-body edits that leave structural graph inputs unchanged yield the exact same
// fingerprint, `loup check` / `ctx` / `review` / `test` reuse the cached Graph IR with 0 rebuilds!
func ComputeGraphFingerprint(repoRoot, specHash, headSHA string, files []*astcore.FileFacts, cfg *config.Config) string {
	h := sha256.New()
	writeSep := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	writeSep(fmt.Sprintf("gver=%d|cver=%d", GraphCacheSchemaVersion, model.CacheSchemaVersion))
	writeSep("spec=" + specHash)
	writeSep("head=" + headSHA)

	if cfg != nil {
		domKeys := make([]string, 0, len(cfg.Domains))
		for k := range cfg.Domains {
			domKeys = append(domKeys, k)
		}
		slices.Sort(domKeys)
		for _, k := range domKeys {
			writeSep("dom:" + k + "=" + cfg.Domains[k].Summary)
		}
		for _, ex := range cfg.Git.ExcludePaths {
			writeSep("ex:" + ex)
		}
		for _, inc := range cfg.Git.IncludePaths {
			writeSep("inc:" + inc)
		}
	}

	if repoRoot != "" {
		// Workspace topology digest
		topo := config.DiscoverWorkspace(repoRoot)
		writeSep(fmt.Sprintf("topo:%s|%s", topo.Kind, topo.PrimaryRoot))
		for _, u := range topo.Units {
			writeSep(fmt.Sprintf("unit:%s|%s|%t", u.Kind, u.Root, u.HasCLITestRunner))
		}

		// Manifests + Unity .asmdef/.asmref/.asmdef.meta digest (sorted deterministically, bounded & ecosystem-aware)
		manifests := collectGraphManifestPaths(repoRoot, topo)
		for _, rel := range manifests {
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if raw, err := os.ReadFile(full); err == nil {
				sum := sha256.Sum256(raw)
				writeSep("mf:" + rel + "=" + hex.EncodeToString(sum[:8]))
			}
		}

		// SCIP files + `.sha` sidecars
		scipCandidates := []string{
			filepath.Join(repoRoot, ".loup", "index.scip"),
			filepath.Join(repoRoot, "index.scip"),
		}
		if matches, err := filepath.Glob(filepath.Join(repoRoot, ".loup", "scip", "*.scip")); err == nil {
			slices.Sort(matches)
			scipCandidates = append(scipCandidates, matches...)
		}
		for _, sp := range scipCandidates {
			if info, err := os.Stat(sp); err == nil && !info.IsDir() {
				rel, _ := filepath.Rel(repoRoot, sp)
				writeSep(fmt.Sprintf("scip:%s|%d|%d", filepath.ToSlash(rel), info.Size(), info.ModTime().UnixNano()))
				if shaRaw, sErr := os.ReadFile(sp + ".sha"); sErr == nil {
					writeSep("scipsha:" + strings.TrimSpace(string(shaRaw)))
				}
			}
		}
	}

	// Sorted structural fingerprint over all FileFacts
	sorted := make([]*astcore.FileFacts, 0, len(files))
	for _, f := range files {
		if f != nil {
			sorted = append(sorted, f)
		}
	}
	slices.SortFunc(sorted, func(a, b *astcore.FileFacts) int {
		return cmp.Compare(a.Path, b.Path)
	})
	for _, f := range sorted {
		writeSep("F:" + f.Path + "|" + string(f.Lang) + "|" + f.Package + "|" + f.BuildTag)
		for _, imp := range f.Imports {
			writeSep(fmt.Sprintf("I:%s|%s|%t|%t", imp.Target, imp.Alias, imp.TypeOnly, imp.Deferred))
			for _, ib := range imp.Bindings {
				writeSep(fmt.Sprintf("IB:%s|%s|%t|%t|%t", ib.LocalName, ib.ImportedName, ib.IsDefault, ib.IsNamespace, ib.IsReExport))
			}
		}
		for _, s := range f.Symbols {
			writeSep(fmt.Sprintf("S:%s|%s|%s|%t|%t|%d|%d|%d|%s",
				s.Kind, s.ParentSym, s.Name, s.Exported, s.IsDefaultExport, s.StartLine, s.EndLine, s.ParamCount, s.Signature))
		}
		for _, r := range f.Refs {
			writeSep(fmt.Sprintf("R:%s|%s|%s|%d|%d", r.Kind, r.Name, r.Qualifier, r.EnclosingSymIdx, r.Line))
		}
		for _, rt := range f.Routes {
			writeSep(fmt.Sprintf("RT:%s|%s|%d", rt.Method, rt.Path, rt.Line))
		}
		for _, tb := range f.Tables {
			writeSep(fmt.Sprintf("TB:%s|%d", tb.Name, tb.Line))
		}
	}

	return hex.EncodeToString(h.Sum(nil)[:16])
}

func collectGraphManifestPaths(repoRoot string, topo config.WorkspaceTopology) []string {
	seen := make(map[string]bool)
	var found []string
	addRel := func(rel string) {
		rel = filepath.ToSlash(rel)
		if rel != "" && !seen[rel] {
			seen[rel] = true
			found = append(found, rel)
		}
	}
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
		"dist": true, "build": true, "target": true, "Library": true, "Temp": true, "Obj": true,
		"Logs": true, "UserSettings": true, ".next": true, ".nuxt": true, "__pycache__": true,
		"Plugins": true, "TextMesh Pro": true, "StreamingAssets": true, "Resources": true, "ThirdParty": true,
	}
	visitedDirs := 0
	const maxManifestWalkDirs = 512
	_ = filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(repoRoot, p)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		depth := strings.Count(rel, "/")
		if d.IsDir() {
			name := d.Name()
			if skipDirs[name] || config.IsEngineCacheDirName(name) || strings.HasPrefix(name, ".") || depth >= 6 {
				return filepath.SkipDir
			}
			visitedDirs++
			if visitedDirs > maxManifestWalkDirs {
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		low := strings.ToLower(base)
		switch {
		case base == "go.work" || base == "go.mod":
			addRel(rel)
		case base == "pnpm-workspace.yaml" || base == "package.json":
			if depth <= 6 {
				addRel(rel)
			}
		case base == "pyproject.toml" || base == "Cargo.toml":
			if depth <= 4 {
				addRel(rel)
			}
		case base == "jsconfig.json" || (strings.HasPrefix(low, "tsconfig") && strings.HasSuffix(low, ".json")):
			addRel(rel)
		case strings.HasSuffix(low, ".asmdef") || strings.HasSuffix(low, ".asmref") || strings.HasSuffix(low, ".asmdef.meta"):
			addRel(rel)
		}
		return nil
	})

	// Unity units: walk `<unityRoot>/Assets` and `<unityRoot>/Packages` down to maxDepth=8 below Assets
	// matching discoverUnityAsmdefs exact depth while skipping engine/asset noise!
	for _, u := range topo.Units {
		if u.Kind != config.ArchetypeUnity {
			continue
		}
		unitRoot := repoRoot
		if u.Root != "" {
			unitRoot = filepath.Join(repoRoot, filepath.FromSlash(u.Root))
		}
		for _, sub := range []string{"Assets", "Packages"} {
			scanRoot := filepath.Join(unitRoot, sub)
			if st, sErr := os.Stat(scanRoot); sErr != nil || !st.IsDir() {
				continue
			}
			uDirs := 0
			_ = filepath.WalkDir(scanRoot, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				subRel, sErr := filepath.Rel(scanRoot, p)
				if sErr != nil {
					return nil
				}
				subRel = filepath.ToSlash(subRel)
				if subRel == "." {
					return nil
				}
				subDepth := strings.Count(subRel, "/")
				if d.IsDir() {
					name := d.Name()
					if skipDirs[name] || config.IsEngineCacheDirName(name) || strings.HasPrefix(name, ".") || subDepth >= 8 {
						return filepath.SkipDir
					}
					uDirs++
					if uDirs > maxManifestWalkDirs {
						return filepath.SkipDir
					}
					return nil
				}
				low := strings.ToLower(d.Name())
				if strings.HasSuffix(low, ".asmdef") || strings.HasSuffix(low, ".asmref") || strings.HasSuffix(low, ".asmdef.meta") {
					if rel, rErr := filepath.Rel(repoRoot, p); rErr == nil {
						addRel(rel)
					}
				}
				return nil
			})
		}
	}

	slices.Sort(found)
	return found
}

// LoadGraphCache loads `<cacheDir>/graph.cbor.zst` if its schema version and Fingerprint match exactly.
// Rebuilds in-memory lookup maps & CSR slices in O(N+E) and binds lazy `domRes`/`resolver` hydration.
func LoadGraphCache(cacheDir, fingerprint, repoRoot string, files []*astcore.FileFacts) (*Graph, bool) {
	if cacheDir == "" || fingerprint == "" {
		return nil, false
	}
	path := filepath.Join(cacheDir, GraphCacheFileName)
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	dec, err := zstd.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	defer dec.Close()
	var payload graphCachePayload
	if err := cbor.NewDecoder(dec).Decode(&payload); err != nil {
		return nil, false
	}
	if payload.SchemaVersion != GraphCacheSchemaVersion || payload.CacheSchemaVer != model.CacheSchemaVersion || payload.Fingerprint != fingerprint {
		return nil, false
	}

	g := &Graph{
		SchemaVersion:     payload.CacheSchemaVer,
		ModulePath:        payload.ModulePath,
		Nodes:             payload.Nodes,
		Edges:             payload.Edges,
		byCanonical:       make(map[string]uint32, len(payload.Nodes)),
		byFile:            make(map[string]uint32, len(files)),
		symCallers:        payload.SymCallers,
		symFileOut:        payload.SymFileOut,
		symFileIn:         payload.SymFileIn,
		symTestFileIn:     payload.SymTestFileIn,
		isNamespaceFanout: payload.IsNamespaceFanout,
		barrelFiles:       payload.BarrelFiles,
		repoRoot:          repoRoot,
		sourceFiles:       files,
	}
	if g.symCallers == nil {
		g.symCallers = make(map[string][]SymbolCaller)
	}
	if g.symFileOut == nil {
		g.symFileOut = make(map[uint32]map[uint32]float64)
	}
	if g.symFileIn == nil {
		g.symFileIn = make(map[uint32][]uint32)
	}
	if g.symTestFileIn == nil {
		g.symTestFileIn = make(map[uint32][]uint32)
	}
	if g.isNamespaceFanout == nil {
		g.isNamespaceFanout = make(map[uint32]bool)
	}
	if g.barrelFiles == nil {
		g.barrelFiles = make(map[uint32]bool)
	}
	for i, n := range g.Nodes {
		id := uint32(i)
		g.byCanonical[n.CanonicalID] = id
		if n.Kind == model.NodeFile && n.File != "" {
			g.byFile[n.File] = id
		}
	}
	g.buildCSR()
	return g, true
}

// SaveGraphCache atomically persists the pre-AttachDocs Graph IR to `<cacheDir>/graph.cbor.zst`.
func SaveGraphCache(cacheDir, fingerprint string, g *Graph) error {
	if cacheDir == "" || fingerprint == "" || g == nil {
		return nil
	}
	// Safety invariant: never persist EdgeDocuments or NodeDocSection (AttachDocs mutates Nodes/Edges).
	nodes := g.Nodes
	edges := g.Edges
	hasDocData := false
	for _, e := range g.Edges {
		if e.Kind == model.EdgeDocuments {
			hasDocData = true
			break
		}
	}
	if !hasDocData {
		for _, n := range g.Nodes {
			if n.Kind == model.NodeDocSection {
				hasDocData = true
				break
			}
		}
	}
	if hasDocData {
		filteredEdges := make([]model.Edge, 0, len(g.Edges))
		for _, e := range g.Edges {
			if e.Kind != model.EdgeDocuments {
				filteredEdges = append(filteredEdges, e)
			}
		}
		edges = filteredEdges
		filteredNodes := make([]model.Node, 0, len(g.Nodes))
		for _, n := range g.Nodes {
			if n.Kind != model.NodeDocSection {
				filteredNodes = append(filteredNodes, n)
			}
		}
		nodes = filteredNodes
	}
	payload := graphCachePayload{
		SchemaVersion:     GraphCacheSchemaVersion,
		CacheSchemaVer:    model.CacheSchemaVersion,
		Fingerprint:       fingerprint,
		ModulePath:        g.ModulePath,
		Nodes:             nodes,
		Edges:             edges,
		SymCallers:        g.symCallers,
		SymFileOut:        g.symFileOut,
		SymFileIn:         g.symFileIn,
		SymTestFileIn:     g.symTestFileIn,
		IsNamespaceFanout: g.isNamespaceFanout,
		BarrelFiles:       g.barrelFiles,
	}
	return withGraphLock(cacheDir, func() error {
		var buf bytes.Buffer
		enc, err := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedDefault))
		if err != nil {
			return err
		}
		if err := cbor.NewEncoder(enc).Encode(&payload); err != nil {
			_ = enc.Close()
			return err
		}
		if err := enc.Close(); err != nil {
			return err
		}
		return model.AtomicWriteFile(filepath.Join(cacheDir, GraphCacheFileName), buf.Bytes(), 0o600)
	})
}

func withGraphLock(cacheDir string, fn func() error) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	lockPath := filepath.Join(cacheDir, graphLockFileName)
	var nonceBuf [8]byte
	_, _ = rand.Read(nonceBuf[:])
	nonce := strconv.Itoa(os.Getpid()) + ":" + strconv.FormatInt(time.Now().UnixNano(), 10) + ":" + hex.EncodeToString(nonceBuf[:])
	acquired := false
	for range 30 {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(nonce)
			_ = f.Close()
			acquired = true
			break
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > graphLockStale {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !acquired {
		return fmt.Errorf("graph cache lock busy (%s)", lockPath)
	}
	defer func() {
		if raw, err := os.ReadFile(lockPath); err == nil && string(raw) == nonce {
			_ = os.Remove(lockPath)
		}
	}()
	return fn()
}

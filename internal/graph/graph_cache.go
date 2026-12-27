package graph

import (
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
// consumed by `graph.Build(repoRoot, files)`.
func ComputeGraphFingerprint(repoRoot, specHash, headSHA string, files []*astcore.FileFacts, cfg *config.Config) string {
	return ComputeGraphFingerprintWithSnapshot(repoRoot, specHash, headSHA, files, cfg, nil, nil, nil)
}

// ComputeGraphFingerprintWithSnapshot avoids directory walks and disk reads on clean tracked manifests
// by scanning `workingFiles` in memory and hashing Git `blobOIDs` directly (0 WalkDir / 0 ReadFile on clean manifests),
// while also probing gitignored root `go.work`, `tsconfig*.json`, and `jsconfig.json` on disk.
func ComputeGraphFingerprintWithSnapshot(
	repoRoot, specHash, headSHA string,
	files []*astcore.FileFacts,
	cfg *config.Config,
	workingFiles []string,
	blobOIDs map[string]string,
	dirtyMap map[string]bool,
) string {
	h := sha256.New()
	var numBuf [64]byte
	writeSep := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	writePart := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{'|'})
	}
	writeInt := func(v int) {
		b := strconv.AppendInt(numBuf[:0], int64(v), 10)
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{'|'})
	}
	writeBool := func(v bool) {
		if v {
			_, _ = h.Write([]byte{'1', '|'})
		} else {
			_, _ = h.Write([]byte{'0', '|'})
		}
	}
	writeEnd := func() {
		_, _ = h.Write([]byte{0})
	}

	writePart("gver")
	writeInt(GraphCacheSchemaVersion)
	writeInt(model.CacheSchemaVersion)
	writeEnd()
	writeSep("spec=" + specHash)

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

	hasSCIP := false
	if repoRoot != "" {
		// Workspace topology digest
		topo := config.DiscoverWorkspace(repoRoot)
		writePart("topo")
		writePart(string(topo.Kind))
		writePart(topo.PrimaryRoot)
		writeEnd()
		for _, u := range topo.Units {
			writePart("unit")
			writePart(string(u.Kind))
			writePart(u.Root)
			writeBool(u.HasCLITestRunner)
			writeEnd()
		}

		// Manifests + Unity .asmdef/.asmref/.asmdef.meta digest
		if len(workingFiles) > 0 {
			manifestSet := make(map[string]bool)
			var manifests []string
			addManifest := func(rel string) {
				rel = filepath.ToSlash(rel)
				if rel != "" && !manifestSet[rel] {
					manifestSet[rel] = true
					manifests = append(manifests, rel)
				}
			}
			for _, rel := range workingFiles {
				norm := filepath.ToSlash(rel)
				if isGraphManifestRelPath(norm) {
					addManifest(norm)
				}
			}
			// Explicitly probe gitignored root manifests (`go.work`, `tsconfig*.json`, `jsconfig.json`) on disk!
			for _, rootName := range []string{"go.work", "tsconfig.json", "tsconfig.base.json", "tsconfig.src.json", "jsconfig.json"} {
				if _, sErr := os.Stat(filepath.Join(repoRoot, rootName)); sErr == nil {
					addManifest(rootName)
				}
			}
			slices.Sort(manifests)
			for _, rel := range manifests {
				if dirtyMap != nil && !dirtyMap[rel] {
					if oid := blobOIDs[rel]; oid != "" {
						writePart("mfoid")
						writePart(rel)
						writePart(oid)
						writeEnd()
						continue
					}
				}
				full := filepath.Join(repoRoot, filepath.FromSlash(rel))
				if raw, err := os.ReadFile(full); err == nil {
					sum := sha256.Sum256(raw)
					writePart("mf")
					writePart(rel)
					_, _ = h.Write(sum[:8])
					writeEnd()
				}
			}
		} else {
			manifests := collectGraphManifestPaths(repoRoot, topo)
			for _, rel := range manifests {
				full := filepath.Join(repoRoot, filepath.FromSlash(rel))
				if raw, err := os.ReadFile(full); err == nil {
					sum := sha256.Sum256(raw)
					writePart("mf")
					writePart(rel)
					_, _ = h.Write(sum[:8])
					writeEnd()
				}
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
				hasSCIP = true
				rel, _ := filepath.Rel(repoRoot, sp)
				writePart("scip")
				writePart(filepath.ToSlash(rel))
				b := strconv.AppendInt(numBuf[:0], info.Size(), 10)
				_, _ = h.Write(b)
				_, _ = h.Write([]byte{'|'})
				b = strconv.AppendInt(numBuf[:0], info.ModTime().UnixNano(), 10)
				_, _ = h.Write(b)
				writeEnd()
				if shaRaw, sErr := os.ReadFile(sp + ".sha"); sErr == nil {
					writeSep("scipsha:" + strings.TrimSpace(string(shaRaw)))
				}
			}
		}
	}
	// Only couple graph fingerprint to HEAD SHA when SCIP staleness depends on HEAD!
	if hasSCIP {
		writeSep("head=" + headSHA)
	}

	// Sorted structural fingerprint over all FileFacts (zero fmt.Sprintf allocations!)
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
		writePart("F")
		writePart(f.Path)
		writePart(string(f.Lang))
		writePart(f.Package)
		writePart(f.BuildTag)
		writeEnd()
		for _, imp := range f.Imports {
			writePart("I")
			writePart(imp.Target)
			writePart(imp.Alias)
			writeBool(imp.TypeOnly)
			writeBool(imp.Deferred)
			writeEnd()
			for _, ib := range imp.Bindings {
				writePart("IB")
				writePart(ib.LocalName)
				writePart(ib.ImportedName)
				writeBool(ib.IsDefault)
				writeBool(ib.IsNamespace)
				writeBool(ib.IsReExport)
				writeEnd()
			}
		}
		for _, s := range f.Symbols {
			writePart("S")
			writePart(s.Kind)
			writePart(s.ParentSym)
			writePart(s.Name)
			writeBool(s.Exported)
			writeBool(s.IsDefaultExport)
			writeInt(s.StartLine)
			writeInt(s.EndLine)
			writeInt(s.ParamCount)
			writePart(s.Signature)
			writeEnd()
		}
		for _, r := range f.Refs {
			writePart("R")
			writePart(r.Kind)
			writePart(r.Name)
			writePart(r.Qualifier)
			writeInt(int(r.EnclosingSymIdx))
			writeInt(r.Line)
			writeEnd()
		}
		for _, rt := range f.Routes {
			writePart("RT")
			writePart(rt.Method)
			writePart(rt.Path)
			writeInt(rt.Line)
			writeEnd()
		}
		for _, tb := range f.Tables {
			writePart("TB")
			writePart(tb.Name)
			writeInt(tb.Line)
			writeEnd()
		}
	}

	return hex.EncodeToString(h.Sum(nil)[:16])
}

func isGraphManifestRelPath(rel string) bool {
	base := filepath.Base(rel)
	low := strings.ToLower(base)
	depth := strings.Count(rel, "/")
	switch {
	case base == "go.work" || base == "go.mod":
		return depth <= 6
	case base == "pnpm-workspace.yaml" || base == "package.json":
		return depth <= 6
	case base == "pyproject.toml" || base == "Cargo.toml":
		return depth <= 4
	case base == "jsconfig.json" || (strings.HasPrefix(low, "tsconfig") && strings.HasSuffix(low, ".json")):
		return depth <= 6
	case strings.HasSuffix(low, ".asmdef") || strings.HasSuffix(low, ".asmref") || strings.HasSuffix(low, ".asmdef.meta"):
		return true
	}
	return false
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
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return nil, false
	}
	plain, err := dec.DecodeAll(raw, nil)
	dec.Close()
	if err != nil {
		return nil, false
	}
	var payload graphCachePayload
	if err := cbor.Unmarshal(plain, &payload); err != nil {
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
		plain, err := cbor.Marshal(&payload)
		if err != nil {
			return err
		}
		enc, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			return err
		}
		comp := enc.EncodeAll(plain, make([]byte, 0, len(plain)/3))
		_ = enc.Close()
		return model.AtomicWriteFile(filepath.Join(cacheDir, GraphCacheFileName), comp, 0o600)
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

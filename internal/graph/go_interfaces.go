package graph

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func isCommonGoSingleMethod(m string) bool {
	if isGenericSymName(m) {
		return true
	}
	switch m {
	case "ServeHTTP", "Flush", "Less", "Swap", "MarshalJSON", "UnmarshalJSON",
		"MarshalText", "UnmarshalText", "Scan", "Do", "Handle", "Validate",
		"Delete", "Create", "Update", "Exec", "Apply", "Encode", "Decode",
		"Clone", "Equal", "Unwrap", "Lock", "Unlock", "Sync", "Stat", "Bytes", "Err", "Done":
		return true
	}
	return false
}

// isGenericNominalLifecycleMethod filters boilerplate/lifecycle OOP interface methods from nominal
// interface caller propagation so `Dispose`/`ToString`/`Update`/`Awake`/`Render` never fan out blindly.
func isGenericNominalLifecycleMethod(name string) bool {
	if isGenericSymName(name) {
		return true
	}
	switch name {
	case "Dispose", "ToString", "Equals", "GetHashCode", "GetEnumerator", "CompareTo", "Execute",
		"Awake", "Start", "Update", "LateUpdate", "FixedUpdate", "OnEnable", "OnDisable", "OnDestroy",
		"Render", "render", "toString", "valueOf", "dispose", "destroy", "onInit", "onDestroy",
		"ngOnInit", "ngOnDestroy", "constructor", "__init__", "__str__", "__repr__", "__eq__", "__hash__":
		return true
	}
	return false
}

// propagateNominalInterfaceCallers propagates callers of `Interface.Method` along existing EdgeExtends
// edges to implementing concrete classes (`Impl.Method`) for nominal OOP languages (TS, C#, Java,
// Kotlin, Python, Rust), strictly capped at <=12 implementors per interface and emitted AFTER direct edges.
func propagateNominalInterfaceCallers(
	g *Graph,
	sorted []*astcore.FileFacts,
	byFileSym map[string]map[string]symDefTarget,
	symCallerSeen map[string]map[string]bool,
	filePairCounts map[[2]uint32]map[string]int,
	testInSeen map[uint32]map[uint32]bool,
	addUniqueEdge func(uint32, uint32, model.EdgeKind, model.EdgeConfidence),
) {
	if g == nil || len(g.Edges) == 0 {
		return
	}
	fileLang := make(map[string]astcore.Language, len(sorted))
	for _, f := range sorted {
		if f != nil {
			fileLang[f.Path] = f.Lang
		}
	}
	isNominalOOPLang := func(lang astcore.Language) bool {
		switch lang {
		case astcore.LangTypeScript, astcore.LangTSX, astcore.LangJavaScript,
			astcore.LangPython, astcore.LangRust, "c_sharp", "java", "kotlin":
			return true
		}
		return false
	}

	// Collect implTypeNodeID -> ifaceTypeNodeID from existing EdgeExtends edges!
	implsByIface := make(map[uint32][]uint32)
	seenPair := make(map[[2]uint32]bool)
	for _, e := range g.Edges {
		if e.Kind != model.EdgeExtends {
			continue
		}
		if int(e.From) >= len(g.Nodes) || int(e.To) >= len(g.Nodes) {
			continue
		}
		fromN := g.Nodes[e.From]
		toN := g.Nodes[e.To]
		if !isNominalOOPLang(fileLang[fromN.File]) {
			continue
		}
		if fromN.Kind != model.NodeExportedSymbol && fromN.Kind != model.NodeInternalSymbol {
			continue
		}
		if toN.Kind != model.NodeExportedSymbol && toN.Kind != model.NodeInternalSymbol {
			continue
		}
		pair := [2]uint32{e.From, e.To}
		if seenPair[pair] {
			continue
		}
		seenPair[pair] = true
		implsByIface[e.To] = append(implsByIface[e.To], e.From)
	}
	if len(implsByIface) == 0 {
		return
	}

	// Snapshot interface method callers deterministically BEFORE mutating g.symCallers / g.Edges!
	ifaceIDs := make([]uint32, 0, len(implsByIface))
	for ifaceID := range implsByIface {
		ifaceIDs = append(ifaceIDs, ifaceID)
	}
	slices.Sort(ifaceIDs)

	type propWork struct {
		ifaceNode model.Node
		implNodes []model.Node
	}
	var work []propWork
	for _, ifaceID := range ifaceIDs {
		implIDs := implsByIface[ifaceID]
		// Cap at <=12 implementors to avoid noisy fan-out on ubiquitous base classes/interfaces!
		if len(implIDs) == 0 || len(implIDs) > 12 {
			continue
		}
		slices.Sort(implIDs)
		var implNodes []model.Node
		for _, iid := range implIDs {
			implNodes = append(implNodes, g.Nodes[iid])
		}
		work = append(work, propWork{ifaceNode: g.Nodes[ifaceID], implNodes: implNodes})
	}

	// Index methods per (file, ParentSym) -> methodLeaf -> symDefTarget
	methodsByType := make(map[string]map[string]symDefTarget)
	for _, f := range sorted {
		if f == nil || !isNominalOOPLang(f.Lang) {
			continue
		}
		sm := byFileSym[f.Path]
		if len(sm) == 0 {
			continue
		}
		for _, s := range f.Symbols {
			if s.Name == "" || !astcore.IsFuncOrMethodKind(s.Kind) {
				continue
			}
			parent := s.ParentSym
			leaf := s.Name
			if parent == "" {
				if p, m, ok := strings.Cut(s.Name, "."); ok {
					parent, leaf = p, m
				}
			}
			if parent == "" || leaf == "" || isGenericNominalLifecycleMethod(leaf) {
				continue
			}
			qual := parent + "." + leaf
			tgt, ok := sm[qual]
			if !ok {
				tgt, ok = sm[leaf]
			}
			if !ok {
				continue
			}
			tk := f.Path + "#" + parent
			if methodsByType[tk] == nil {
				methodsByType[tk] = make(map[string]symDefTarget)
			}
			methodsByType[tk][leaf] = tgt
		}
	}

	// Freeze initial callers snapshot across all interface methods so multi-level hierarchies stay 100% deterministic!
	initialCallers := make(map[string][]SymbolCaller)
	for _, w := range work {
		ifaceKey := w.ifaceNode.File + "#" + w.ifaceNode.Name
		for _, ifaceMethTgt := range methodsByType[ifaceKey] {
			ck := ifaceMethTgt.file + "#" + ifaceMethTgt.name
			if _, ok := initialCallers[ck]; !ok {
				if list := g.symCallers[ck]; len(list) > 0 {
					initialCallers[ck] = slices.Clone(list)
				}
			}
		}
	}

	for _, w := range work {
		ifaceKey := w.ifaceNode.File + "#" + w.ifaceNode.Name
		ifaceMethods := methodsByType[ifaceKey]
		if len(ifaceMethods) == 0 {
			continue
		}
		leaves := make([]string, 0, len(ifaceMethods))
		for leaf := range ifaceMethods {
			leaves = append(leaves, leaf)
		}
		slices.Sort(leaves)
		for _, leaf := range leaves {
			ifaceMethTgt := ifaceMethods[leaf]
			callers := initialCallers[ifaceMethTgt.file+"#"+ifaceMethTgt.name]
			if len(callers) == 0 {
				continue
			}
			for _, implNode := range w.implNodes {
				implMethTgt, ok := methodsByType[implNode.File+"#"+implNode.Name][leaf]
				if !ok || implMethTgt.symID == ifaceMethTgt.symID {
					continue
				}
				implSymKey := implMethTgt.file + "#" + implMethTgt.name
				if symCallerSeen[implSymKey] == nil {
					symCallerSeen[implSymKey] = make(map[string]bool)
				}
				for _, c := range callers {
					if c.CallerFile == implMethTgt.file && c.CallerSym == implMethTgt.name {
						continue
					}
					dedupKey := c.CallerFile + "#" + c.CallerSym
					if symCallerSeen[implSymKey][dedupKey] {
						// Already directly called -> never double-count filePairCounts or emit duplicate callers!
						continue
					}
					symCallerSeen[implSymKey][dedupKey] = true
					g.symCallers[implSymKey] = append(g.symCallers[implSymKey], SymbolCaller{
						CallerFile: c.CallerFile,
						CallerSym:  c.CallerSym,
						Line:       c.Line,
						Kind:       c.Kind,
						Confidence: model.ConfAST,
					})
					if callerFID, ok := g.byFile[c.CallerFile]; ok {
						callerNodeID := callerFID
						if c.CallerSym != "" {
							if sid, ok := g.byCanonical["sym:"+c.CallerFile+"#"+c.CallerSym]; ok {
								callerNodeID = sid
							} else if sm := byFileSym[c.CallerFile]; sm != nil {
								if ct, ok := sm[c.CallerSym]; ok {
									callerNodeID = ct.symID
								}
							}
						}
						if callerNodeID != implMethTgt.symID {
							addUniqueEdge(callerNodeID, implMethTgt.symID, model.EdgeCalls, model.ConfAST)
						}
						if c.CallerFile != implMethTgt.file {
							if astcore.IsTestFile(c.CallerFile) {
								if testInSeen[implMethTgt.fileID] == nil {
									testInSeen[implMethTgt.fileID] = make(map[uint32]bool)
								}
								if !testInSeen[implMethTgt.fileID][callerFID] {
									testInSeen[implMethTgt.fileID][callerFID] = true
									g.symTestFileIn[implMethTgt.fileID] = append(g.symTestFileIn[implMethTgt.fileID], callerFID)
								}
							} else {
								pair := [2]uint32{callerFID, implMethTgt.fileID}
								if filePairCounts[pair] == nil {
									filePairCounts[pair] = make(map[string]int)
								}
								filePairCounts[pair][implMethTgt.name]++
							}
						}
					}
				}
			}
		}
	}
}

// matchGoStructuralInterfaces links concrete Go types implementing 100% of an interface's methods
// (>= 2 methods or 1 non-generic method, matching arity, 1-hop embedded interfaces, <= 6 concrete matches,
// same-dir for unexported methods) with EdgeExtends(ConfAST) and propagates interface method callers + EdgeCalls.
func matchGoStructuralInterfaces(
	g *Graph, sorted []*astcore.FileFacts, resolver *depResolver,
	byFileSym map[string]map[string]symDefTarget, byGoPkgSym map[string]map[string][]symDefTarget,
	symCallerSeen map[string]map[string]bool, filePairCounts map[[2]uint32]map[string]int,
	testInSeen map[uint32]map[uint32]bool, addUniqueEdge func(uint32, uint32, model.EdgeKind, model.EdgeConfidence),
) {
	type goMethodMeta struct {
		tgt        symDefTarget
		paramCount int
	}
	type goTypeMethods struct {
		dir, name        string
		typeTgt          symDefTarget
		hasUnexpMeth     bool
		hasExternalEmbed bool
		methods          map[string]goMethodMeta
	}
	ifaces := make(map[string]*goTypeMethods)
	concretes := make(map[string]*goTypeMethods)
	resolveType := func(dir, name string) symDefTarget {
		if list := byGoPkgSym["go\x00"+dir][name]; len(list) > 0 {
			return list[0]
		}
		return symDefTarget{}
	}
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(f.Path)
		for _, s := range f.Symbols {
			if s.Kind == "interface" {
				k := dir + "\x00" + s.Name
				if ifaces[k] == nil {
					ifaces[k] = &goTypeMethods{dir: dir, name: s.Name, typeTgt: resolveType(dir, s.Name), methods: make(map[string]goMethodMeta)}
				}
			}
		}
	}
	if len(ifaces) == 0 {
		return
	}
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(f.Path)
		for _, s := range f.Symbols {
			if s.Kind != "method" || s.ParentSym == "" {
				continue
			}
			_, leaf, ok := strings.Cut(s.Name, ".")
			if !ok || leaf == "" {
				leaf = s.Name
			}
			tgt, exists := byFileSym[f.Path][s.ParentSym+"."+leaf]
			if !exists {
				continue
			}
			k := dir + "\x00" + s.ParentSym
			if iface := ifaces[k]; iface != nil {
				iface.methods[leaf] = goMethodMeta{tgt: tgt, paramCount: s.ParamCount}
				if leaf[0] < 'A' || leaf[0] > 'Z' {
					iface.hasUnexpMeth = true
				}
			} else {
				ct := concretes[k]
				if ct == nil {
					ct = &goTypeMethods{dir: dir, name: s.ParentSym, typeTgt: resolveType(dir, s.ParentSym), methods: make(map[string]goMethodMeta)}
					concretes[k] = ct
				}
				ct.methods[leaf] = goMethodMeta{tgt: tgt, paramCount: s.ParamCount}
			}
		}
	}
	// Expand 1-hop embedded Go interfaces (`type ReadWriter interface { Reader; Write() }`):
	// inherit embedded repo-interface methods, or mark hasExternalEmbed if the embedded interface is external/stdlib.
	type embedCopy struct {
		dst *goTypeMethods
		src *goTypeMethods
	}
	var embedCopies []embedCopy
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(f.Path)
		var impDirByLocal map[string]string
		for _, ref := range f.Refs {
			if ref.Kind != "extends" || ref.EnclosingSymIdx < 0 || int(ref.EnclosingSymIdx) >= len(f.Symbols) {
				continue
			}
			enc := f.Symbols[ref.EnclosingSymIdx]
			if enc.Kind != "interface" {
				continue
			}
			outer := ifaces[dir+"\x00"+enc.Name]
			if outer == nil {
				continue
			}
			targetDir := dir
			if ref.Qualifier != "" {
				if impDirByLocal == nil {
					impDirByLocal = make(map[string]string, len(f.Imports))
					for _, imp := range f.Imports {
						local := imp.Alias
						if local == "" {
							local = path.Base(imp.Target)
						}
						if local == "" || local == "_" || local == "." || resolver == nil {
							continue
						}
						if tIDs, _ := resolver.resolve(f.Path, f.Lang, imp.Target); len(tIDs) > 0 {
							impDirByLocal[local] = path.Dir(g.Nodes[tIDs[0]].File)
						}
					}
				}
				d, ok := impDirByLocal[ref.Qualifier]
				if !ok {
					outer.hasExternalEmbed = true
					continue
				}
				targetDir = d
			}
			embedded := ifaces[targetDir+"\x00"+ref.Name]
			if embedded == nil {
				outer.hasExternalEmbed = true
				continue
			}
			if embedded != outer {
				embedCopies = append(embedCopies, embedCopy{dst: outer, src: embedded})
			}
		}
	}
	// Bounded fixed-point expansion (depth <= 4) of embedded Go interfaces so multi-hop chains
	// (`Top -> Mid -> Base`) are order-independent, complete, and propagate `hasExternalEmbed` soundly!
	for range 4 {
		changed := false
		snapMethods := make(map[*goTypeMethods]map[string]goMethodMeta, len(embedCopies))
		snapUnexp := make(map[*goTypeMethods]bool, len(embedCopies))
		snapExt := make(map[*goTypeMethods]bool, len(embedCopies))
		for _, ec := range embedCopies {
			if _, ok := snapMethods[ec.src]; !ok {
				snapMethods[ec.src] = maps.Clone(ec.src.methods)
				snapUnexp[ec.src] = ec.src.hasUnexpMeth
				snapExt[ec.src] = ec.src.hasExternalEmbed
			}
		}
		for _, ec := range embedCopies {
			if snapExt[ec.src] && !ec.dst.hasExternalEmbed {
				ec.dst.hasExternalEmbed = true
				changed = true
			}
			if snapUnexp[ec.src] && !ec.dst.hasUnexpMeth {
				ec.dst.hasUnexpMeth = true
				changed = true
			}
			for m, meta := range snapMethods[ec.src] {
				if _, exists := ec.dst.methods[m]; !exists {
					ec.dst.methods[m] = meta
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}

	concKeys := slices.Sorted(maps.Keys(concretes))
	for _, ik := range slices.Sorted(maps.Keys(ifaces)) {
		iface := ifaces[ik]
		if len(iface.methods) == 0 || iface.hasExternalEmbed {
			continue
		}
		if len(iface.methods) == 1 {
			var only string
			for m := range iface.methods {
				only = m
			}
			if isCommonGoSingleMethod(only) {
				continue
			}
		}
		var matched []*goTypeMethods
		for _, ck := range concKeys {
			ct := concretes[ck]
			if len(ct.methods) < len(iface.methods) || (iface.hasUnexpMeth && ct.dir != iface.dir) {
				continue
			}
			allOK := true
			for m, im := range iface.methods {
				cm, ok := ct.methods[m]
				if !ok || (im.paramCount > 0 && cm.paramCount > 0 && im.paramCount != cm.paramCount) {
					allOK = false
					break
				}
			}
			if allOK {
				matched = append(matched, ct)
				if len(matched) > 6 {
					break
				}
			}
		}
		if len(matched) == 0 || len(matched) > 6 {
			continue
		}
		for _, ct := range matched {
			if ct.typeTgt.symID != 0 && iface.typeTgt.symID != 0 && ct.typeTgt.symID != iface.typeTgt.symID {
				addUniqueEdge(ct.typeTgt.symID, iface.typeTgt.symID, model.EdgeExtends, model.ConfAST)
			}
			for m, im := range iface.methods {
				cmTgt := ct.methods[m].tgt
				cmKey := cmTgt.file + "#" + cmTgt.name
				for _, c := range g.symCallers[im.tgt.file+"#"+im.tgt.name] {
					if symCallerSeen[cmKey] == nil {
						symCallerSeen[cmKey] = make(map[string]bool)
					}
					if symCallerSeen[cmKey][c.CallerFile+"#"+c.CallerSym] {
						continue
					}
					symCallerSeen[cmKey][c.CallerFile+"#"+c.CallerSym] = true
					g.symCallers[cmKey] = append(g.symCallers[cmKey], SymbolCaller{
						CallerFile: c.CallerFile, CallerSym: c.CallerSym, Line: c.Line, Kind: c.Kind, Confidence: model.ConfAST,
					})
					if fromID, ok := g.byFile[c.CallerFile]; ok {
						callerNodeID := fromID
						if c.CallerSym != "" {
							if sid, ok2 := g.byCanonical["sym:"+c.CallerFile+"#"+c.CallerSym]; ok2 {
								callerNodeID = sid
							}
						}
						addUniqueEdge(callerNodeID, cmTgt.symID, model.EdgeCalls, model.ConfAST)
						if cmTgt.file != c.CallerFile {
							if astcore.IsTestFile(c.CallerFile) {
								if testInSeen[cmTgt.fileID] == nil {
									testInSeen[cmTgt.fileID] = make(map[uint32]bool)
								}
								if !testInSeen[cmTgt.fileID][fromID] {
									testInSeen[cmTgt.fileID][fromID] = true
									g.symTestFileIn[cmTgt.fileID] = append(g.symTestFileIn[cmTgt.fileID], fromID)
								}
							} else {
								pair := [2]uint32{fromID, cmTgt.fileID}
								if filePairCounts[pair] == nil {
									filePairCounts[pair] = make(map[string]int)
								}
								filePairCounts[pair][cmTgt.name]++
							}
						}
					}
				}
			}
		}
	}
}

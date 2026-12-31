package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// trustedKBDirsFromRef reads docs.kb_dirs strictly from baseRef loup.toml when present,
// preventing a PR from redefining kb_dirs to drop active KB checks in CI!
func trustedKBDirsFromRef(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback []string) []string {
	if repo != nil && baseRef != "" {
		if raw, err := repo.ShowFile(ctx, baseRef, config.DefaultFileName); err == nil && len(raw) > 0 {
			baseCfg := config.Default()
			if toml.Unmarshal(raw, &baseCfg) == nil {
				config.NormalizeAndApplyEnv(&baseCfg)
				if baseCfg.Validate() == nil && len(baseCfg.Docs.KBDirs) > 0 {
					return baseCfg.Docs.KBDirs
				}
			}
		}
	}
	if len(fallback) == 0 {
		return docindex.DefaultKBDirs
	}
	return fallback
}

// indexDocs parses & caches all retrievable Markdown docs + KB notes into <git-dir>/loup/docs.cbor.zst,
// keyed by Git Blob OID for clean files and SHA-256 for dirty files (0 mtime heuristics!).
// Recomputes KBNote.Backlinks in memory in O(N) on every load.
func indexDocs(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, workingFiles []string) ([]model.KBNote, []model.DocSection) {
	if repo == nil {
		return nil, nil
	}
	if len(workingFiles) == 0 {
		var err error
		workingFiles, err = repo.ListWorkingFiles(ctx)
		if err != nil {
			return nil, nil
		}
	}
	kbDirs := cfg.Docs.KBDirs
	cache := docindex.LoadDocsCacheWithSeed(repo.CacheDir(), repo.SharedCacheDir(), kbDirs)
	var blobOIDs map[string]string
	var dirtyMap map[string]bool
	var dirtyErr error
	if snap, ok := getCachedRepoSnapshot(repo.TopLevel); ok {
		blobOIDs, dirtyMap, dirtyErr = snap.BlobOIDs, snap.DirtyMap, snap.DirtyErr
	} else {
		blobOIDs, _ = repo.ListBlobOIDs(ctx)
		dirtyMap, dirtyErr = repo.DirtyPaths(ctx)
	}
	canUseBlobOID := dirtyErr == nil && len(blobOIDs) > 0

	activeKeys := make(map[string]bool)
	cacheDirty := false
	docHits, docMisses := 0, 0
	var notes []model.KBNote
	var sections []model.DocSection

	for _, rel := range workingFiles {
		if !docindex.IsRetrievableDoc(rel) {
			continue
		}
		var key string
		var entry *docindex.CachedDocFile
		if canUseBlobOID && !dirtyMap[rel] {
			if oid, ok := blobOIDs[rel]; ok && oid != "" {
				key = docindex.BlobCacheKey(rel, oid)
				if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
					entry = cached
					docHits++
				}
			}
		}
		if entry == nil {
			raw, err := repo.ReadWorkingFile(rel)
			if err != nil || len(raw) == 0 || len(raw) > 2*1024*1024 {
				continue
			}
			if key == "" {
				key = docindex.ContentCacheKey(rel, raw)
			}
			if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
				entry = cached
				docHits++
			} else {
				docMisses++
				secs := docindex.ParseMarkdown(rel, raw)
				var notePtr *model.KBNote
				if n, ok := docindex.ParseKBNote(rel, raw, kbDirs); ok {
					nCopy := n
					notePtr = &nCopy
				}
				entry = &docindex.CachedDocFile{
					Sections: secs,
					Note:     notePtr,
				}
				cache.ByContentKey[key] = entry
				cacheDirty = true
			}
		}
		activeKeys[key] = true
		sections = append(sections, entry.Sections...)
		if entry.Note != nil {
			notes = append(notes, *entry.Note)
		}
	}
	recordCacheKindStats("docs", docHits, docMisses)

	if cacheDirty || len(cache.ByContentKey) > len(activeKeys) {
		cache.Prune(activeKeys)
		_ = cache.Save(repo.CacheDir())
	}

	notes = docindex.DeduplicateMirroredNotes(notes)
	docindex.ComputeBacklinks(notes)
	return notes, sections
}

// indexDocsAtRef parses retrievable Markdown docs + KB notes strictly from a committed git ref (CI snapshot).
func indexDocsAtRef(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ref string) ([]model.KBNote, []model.DocSection) {
	if repo == nil || ref == "" {
		return nil, nil
	}
	var treeFiles []string
	var err error
	if ref == ":0" {
		treeFiles, err = repo.ListIndexFiles(ctx)
	} else {
		treeFiles, err = repo.ListTreeFiles(ctx, ref, "")
	}
	if err != nil {
		return nil, nil
	}
	var mdPaths, specs []string
	for _, rel := range treeFiles {
		if !docindex.IsRetrievableDoc(rel) {
			continue
		}
		mdPaths = append(mdPaths, rel)
		specs = append(specs, ref+":"+rel)
	}
	if len(mdPaths) == 0 {
		return nil, nil
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	var notes []model.KBNote
	var sections []model.DocSection
	for _, rel := range mdPaths {
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs[ref+":"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, ref, rel)
		}
		if len(raw) == 0 {
			continue
		}
		sections = append(sections, docindex.ParseMarkdown(rel, raw)...)
		if n, ok := docindex.ParseKBNote(rel, raw, cfg.Docs.KBDirs); ok {
			notes = append(notes, n)
		}
	}
	notes = docindex.DeduplicateMirroredNotes(notes)
	docindex.ComputeBacklinks(notes)
	return notes, sections
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdKB(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup kb <add | new <slug> | list [--tag <t>] [--for <scope>] | check | handoff \"<note>\" | prune | forget <id> | reverify [<id>|--stale]>")
		return model.ExitRuntimeError
	}
	if isHelpArg(args[0]) {
		fmt.Println("usage: loup kb <add | new <slug> | list [--tag <t>] [--for <scope>] | check | handoff \"<note>\" | prune | forget <id> | reverify [<id>|--stale]>")
		return model.ExitOK
	}

	switch args[0] {
	case "handoff":
		fs := flag.NewFlagSet("kb handoff", flag.ContinueOnError)
		listFlag := fs.Bool("list", false, "List saved session handoff notes for current branch")
		clearFlag := fs.Bool("clear", false, "Clear saved session handoff notes for current branch")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		repo, _, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup kb handoff: %v\n", err)
			return model.ExitRuntimeError
		}
		branch := resolveTelemetryBranch(repo)
		stateDir := sharedRunsDir(repo)
		wtName := filepath.Base(repo.TopLevel)
		if *clearFlag {
			n, cErr := clearSessionHandoff(stateDir, branch)
			if cErr != nil {
				fmt.Fprintf(os.Stderr, "loup kb handoff --clear: %v\n", cErr)
				return model.ExitRuntimeError
			}
			// Also clear legacy per-worktree session-state.jsonl so fallback read never resurrects cleared notes!
			if repo.CacheDir() != "" && repo.CacheDir() != stateDir {
				if nLeg, lErr := clearSessionHandoff(repo.CacheDir(), branch); lErr == nil {
					n += nLeg
				}
			}
			fmt.Printf("loup kb handoff: cleared %d handoff note(s) for branch %q\n", n, branch)
			return model.ExitOK
		}
		if *listFlag {
			items := readBoundedSessionHandoffWithFallback(stateDir, repo.CacheDir(), branch, 50)
			if len(items) == 0 {
				fmt.Printf("loup kb handoff: 0 saved handoff notes for branch %q\n", branch)
				return model.ExitOK
			}
			fmt.Printf("=== SESSION HANDOFF (%d note(s) on %s) ===\n", len(items), branch)
			for _, it := range items {
				fmt.Printf("  - %s\n", it)
			}
			return model.ExitOK
		}
		note := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if note == "" {
			fmt.Fprintln(os.Stderr, "usage: loup kb handoff \"<goal / tried / next step>\" | loup kb handoff --list | loup kb handoff --clear")
			return model.ExitRuntimeError
		}
		if err := appendBoundedSessionHandoffWithWorktree(stateDir, branch, wtName, note); err != nil {
			fmt.Fprintf(os.Stderr, "loup kb handoff: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup kb handoff: saved session handoff note for branch %q (surfaced in `loup ctx --diff`)\n", branch)
		return model.ExitOK
	case "add":
		return cmdRemember(ctx, args[1:])
	case "prune":
		return cmdRemember(ctx, append([]string{"--prune"}, args[1:]...))
	case "forget":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup kb forget <id>")
			return model.ExitOK
		}
		id, rest := extractFirstPositionalArg(args[1:], map[string]bool{})
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: loup kb forget <id>")
			return model.ExitRuntimeError
		}
		return cmdRemember(ctx, append([]string{"--forget", id}, rest...))
	case "reverify":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup kb reverify <id> [--anchor <path#Sym>] | loup kb reverify --stale [--rebind] [--dry-run]")
			return model.ExitOK
		}
		// Support `loup kb reverify --stale [--dry-run]` as well as single-record `loup kb reverify <id> [--anchor ...]`.
		hasStaleFlag := false
		for _, a := range args[1:] {
			if a == "--stale" || a == "-stale" {
				hasStaleFlag = true
				break
			}
		}
		if hasStaleFlag {
			if pos, _ := extractFirstPositionalArg(args[1:], map[string]bool{"anchor": true}); pos != "" {
				fmt.Fprintln(os.Stderr, "loup kb reverify: cannot combine --stale with an explicit record ID")
				return model.ExitRuntimeError
			}
			return cmdRemember(ctx, append([]string{"--reverify-stale"}, args[1:]...))
		}
		id, rest := extractFirstPositionalArg(args[1:], map[string]bool{"anchor": true})
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: loup kb reverify <id> [--anchor <path#Sym>] | loup kb reverify --stale [--dry-run]")
			return model.ExitRuntimeError
		}
		return cmdRemember(ctx, append([]string{"--reverify", id}, rest...))
	case "new":
		fs := flag.NewFlagSet("kb new", flag.ContinueOnError)
		titleFlag := fs.String("title", "", "Optional note title (defaults to title-cased slug)")
		var forTargets multiStringFlag
		fs.Var(&forTargets, "for", "Anchor path, file#Symbol, or route (repeatable)")
		var flagArgs, posArgs []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				posArgs = append(posArgs, args[i+1:]...)
				break
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				flagArgs = append(flagArgs, a)
				if (a == "--for" || a == "-for" || a == "--title" || a == "-title") && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			} else {
				posArgs = append(posArgs, a)
			}
		}
		if code, ok := parseFlags(fs, flagArgs); !ok {
			return code
		}
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) == 0 {
			fmt.Fprintln(os.Stderr, "usage: loup kb new <slug> [--for <path|symbol|route>]")
			return model.ExitRuntimeError
		}
		slug := sanitizeKBSlug(posArgs[0])
		if slug == "" {
			fmt.Fprintf(os.Stderr, "loup kb new: invalid slug %q\n", posArgs[0])
			return model.ExitRuntimeError
		}
		repo, cfg, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup kb new: %v\n", err)
			return model.ExitRuntimeError
		}
		kbDir := "docs/kb"
		if len(cfg.Docs.KBDirs) > 0 && strings.TrimSpace(cfg.Docs.KBDirs[0]) != "" {
			kbDir = strings.Trim(strings.ReplaceAll(filepath.ToSlash(cfg.Docs.KBDirs[0]), `\`, "/"), "/")
		}
		outPath := filepath.Clean(filepath.Join(repo.TopLevel, filepath.FromSlash(kbDir), slug+".md"))
		if relCheck, rErr := filepath.Rel(repo.TopLevel, outPath); rErr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
			fmt.Fprintf(os.Stderr, "loup kb new: refusing to write outside repository: %q\n", outPath)
			return model.ExitRuntimeError
		}
		if _, err := os.Stat(outPath); err == nil {
			fmt.Fprintf(os.Stderr, "loup kb new: note already exists at %s/%s.md\n", kbDir, slug)
			return model.ExitRuntimeError
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "loup kb new: %v\n", err)
			return model.ExitRuntimeError
		}
		title := cmp.Or(strings.TrimSpace(*titleFlag), titleFromSlug(slug))
		content := docindex.RenderKBTemplate(slug, title, forTargets)
		if err := os.WriteFile(outPath, []byte(content), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "loup kb new: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup kb new: created %s/%s.md\n", kbDir, slug)
		return model.ExitOK

	case "list":
		fs := flag.NewFlagSet("kb list", flag.ContinueOnError)
		tagFilter := fs.String("tag", "", "Filter notes by tag")
		forScope := fs.String("for", "", "Filter memory records by scope")
		format := fs.String("format", "text", "Output format: text | json")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		if err := validateFormat(*format, "text", "json"); err != nil {
			fmt.Fprintf(os.Stderr, "loup kb list: %v\n", err)
			return model.ExitRuntimeError
		}
		repo, cfg, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup kb list: %v\n", err)
			return model.ExitRuntimeError
		}
		var notes []model.KBNote
		if *forScope == "" {
			notes, _ = indexDocs(ctx, repo, cfg, nil)
		}
		memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
		if *forScope != "" {
			scopeFilter := docindex.NormalizeMemoryScope(*forScope)
			filteredMem := make([]model.MemoryRecord, 0, len(memRecs))
			for _, r := range memRecs {
				if strings.EqualFold(r.Scope, scopeFilter) ||
					docindex.MemoryScopeMatchesPath(scopeFilter, r.Scope) ||
					docindex.MemoryScopeMatchesPath(r.Scope, scopeFilter) {
					filteredMem = append(filteredMem, r)
				}
			}
			memRecs = filteredMem
		}
		if *tagFilter != "" {
			want := strings.ToLower(strings.TrimSpace(*tagFilter))
			var filteredNotes []model.KBNote
			for _, n := range notes {
				if slices.Contains(n.Tags, want) {
					filteredNotes = append(filteredNotes, n)
				}
			}
			notes = filteredNotes
			var filteredMems []model.MemoryRecord
			for _, r := range memRecs {
				for _, t := range r.Tags {
					if strings.EqualFold(strings.TrimSpace(t), want) {
						filteredMems = append(filteredMems, r)
						break
					}
				}
			}
			memRecs = filteredMems
		}
		slices.SortFunc(notes, func(a, b model.KBNote) int { return cmp.Compare(a.File, b.File) })
		codeInvs := collectCodeInvariants(ctx, repo, *forScope)
		if *format == "json" {
			if notes == nil {
				notes = []model.KBNote{}
			}
			if memRecs == nil {
				memRecs = []model.MemoryRecord{}
			}
			if codeInvs == nil {
				codeInvs = []codeInvariantEntry{}
			}
			unified := struct {
				Notes      []model.KBNote       `json:"notes"`
				Memories   []model.MemoryRecord `json:"memories"`
				Invariants []codeInvariantEntry `json:"invariants"`
			}{
				Notes:      notes,
				Memories:   memRecs,
				Invariants: codeInvs,
			}
			if err := writeJSON(unified); err != nil {
				fmt.Fprintf(os.Stderr, "loup kb list: %v\n", err)
				return model.ExitRuntimeError
			}
			return model.ExitOK
		}
		if len(notes) == 0 && len(memRecs) == 0 && len(codeInvs) == 0 {
			fmt.Println("loup kb list: 0 knowledge notes, memory records, or code invariants found (create one with `loup kb new <slug>` or `loup kb add \"<rule>\" --for <scope>`).")
			return model.ExitOK
		}
		if len(notes) > 0 {
			fmt.Printf("=== LOUP KNOWLEDGE BASE (%d note(s)) ===\n", len(notes))
			for _, n := range notes {
				tagStr := ""
				if len(n.Tags) > 0 {
					tagStr = " [" + strings.Join(n.Tags, ", ") + "]"
				}
				blStr := ""
				if len(n.Backlinks) > 0 {
					blStr = fmt.Sprintf(" <- %d backlink(s)", len(n.Backlinks))
				}
				fmt.Printf("  %-10s %-28s %s (%s, ~%d tok)%s%s\n", "["+n.Status+"]", n.ID, n.Title, n.File, n.TokenCount, tagStr, blStr)
			}
		}
		if len(memRecs) > 0 {
			var allAnchors []string
			for _, r := range memRecs {
				allAnchors = append(allAnchors, r.Anchors...)
			}
			anchorFiles := make(map[string]*astcore.FileFacts)
			if len(allAnchors) > 0 {
				for _, ff := range parseAnchorFiles(repo.TopLevel, allAnchors) {
					if ff != nil {
						anchorFiles[filepath.ToSlash(ff.Path)] = ff
					}
				}
			}
			rawLookup := diskRawLookup(repo.TopLevel)
			type memRow struct {
				rec    model.MemoryRecord
				stale  bool
				reason string
			}
			var freshRows, staleRows []memRow
			for _, r := range memRecs {
				stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(r, anchorFiles, rawLookup)
				row := memRow{rec: r, stale: stale, reason: reason}
				if stale {
					staleRows = append(staleRows, row)
				} else {
					freshRows = append(freshRows, row)
				}
			}
			fmt.Printf("=== SCOPED MEMORY RECORDS (%d in %s) ===\n", len(memRecs), docindex.MemoryJSONLRelPath)
			for _, row := range append(freshRows, staleRows...) {
				r := row.rec
				extra := ""
				if len(r.Anchors) > 0 {
					extra = " [anchors: " + strings.Join(r.Anchors, ", ") + "]"
				}
				if row.stale {
					extra += " [STALE: " + cmp.Or(row.reason, "anchored symbol changed") + "]"
				}
				fmt.Printf("  - [%s] (%s %s)%s %s\n", r.Scope, r.ID, r.Kind, extra, r.Text)
			}
		}
		if len(codeInvs) > 0 {
			fmt.Printf("=== CODE INVARIANTS (%d `// loup:invariant:`) ===\n", len(codeInvs))
			for _, inv := range codeInvs {
				fmt.Printf("  - %s:%d — %s\n", inv.File, inv.Line, inv.Text)
			}
		}
		return model.ExitOK

	case "check":
		fs := flag.NewFlagSet("kb check", flag.ContinueOnError)
		format := fs.String("format", "text", "Output format: text | json")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		if err := validateFormat(*format, "text", "json"); err != nil {
			fmt.Fprintf(os.Stderr, "loup kb check: %v\n", err)
			return model.ExitRuntimeError
		}
		repo, cfg, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup kb check: %v\n", err)
			return model.ExitRuntimeError
		}
		files, _, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
		notes, _ := indexDocs(ctx, repo, cfg, workingFiles)
		rawFindings := verify.CheckKBIntegrity(notes, files, workingFiles, nil)
		// Unified KB check: detect corrupt JSONL lines, dead `--for` scopes, AND stale AST anchors in `.loup/memory.jsonl`!
		if rawJSONL, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath))); rErr == nil && len(rawJSONL) > 0 {
			_, badLines := docindex.InspectMemoryJSONL(rawJSONL)
			for _, ln := range badLines {
				rawFindings = append(rawFindings, model.Finding{
					RuleID:       "MEMORY_JSONL_CORRUPT",
					Category:     "kb",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         docindex.MemoryJSONLRelPath,
					Line:         ln,
					Message:      fmt.Sprintf("Malformed or unsafe JSONL record on line %d of %s", ln, docindex.MemoryJSONLRelPath),
					FixHint:      "Fix or remove the invalid JSONL line in .loup/memory.jsonl.",
				})
			}
		}
		memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
		if len(memRecs) > 0 {
			filesByPath := make(map[string]*astcore.FileFacts, len(files))
			for _, f := range files {
				if f != nil {
					filesByPath[filepath.ToSlash(f.Path)] = f
				}
			}
			rawLookup := diskRawLookup(repo.TopLevel)
			for _, r := range memRecs {
				if len(workingFiles) > 0 && !memoryScopeMatchesAnyRepoFile(r.Scope, workingFiles) {
					rawFindings = append(rawFindings, model.Finding{
						RuleID:       "MEMORY_SCOPE_DEAD",
						Category:     "kb",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         docindex.MemoryJSONLRelPath,
						Line:         1,
						Message:      fmt.Sprintf("Memory record %s has dead --for scope %q (matches 0 repo files)", r.ID, r.Scope),
						FixHint:      fmt.Sprintf("Run `loup kb prune` or `loup kb forget %s`.", r.ID),
					})
				}
				if len(r.Anchors) == 0 {
					continue
				}
				if stale, detail := docindex.MemoryAnchorDriftStatusWithRaw(r, filesByPath, rawLookup); stale {
					rawFindings = append(rawFindings, model.Finding{
						RuleID:       "MEMORY_ANCHOR_STALE",
						Category:     "kb",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         docindex.MemoryJSONLRelPath,
						Line:         1,
						Message:      fmt.Sprintf("Memory record %s (%s) has stale AST anchor: %s", r.ID, r.Scope, detail),
						FixHint:      fmt.Sprintf("Run `loup kb reverify %s` after reviewing the invariant, or `loup kb forget %s`.", r.ID, r.ID),
					})
				}
			}
		}
		// Verify inline `// loup:invariant:` code comments (flag exact duplicates within a file).
		invTotal := 0
		for _, ff := range files {
			if ff == nil || len(ff.Invariants) == 0 {
				continue
			}
			seenInv := make(map[string]int, len(ff.Invariants))
			for _, inv := range ff.Invariants {
				invTotal++
				normTxt := strings.ToLower(strings.TrimSpace(inv.Text))
				if normTxt == "" {
					rawFindings = append(rawFindings, model.Finding{
						RuleID:       "CODE_INVARIANT_EMPTY",
						Category:     "kb",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         ff.Path,
						Line:         max(1, inv.Line),
						Message:      "Empty `// loup:invariant:` annotation has no rule text",
						FixHint:      "Add a concise invariant rule after `loup:invariant:` or remove the empty comment.",
					})
					continue
				}
				if prevLn, dup := seenInv[normTxt]; dup {
					rawFindings = append(rawFindings, model.Finding{
						RuleID:       "CODE_INVARIANT_DUPLICATE",
						Category:     "kb",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         ff.Path,
						Line:         max(1, inv.Line),
						Message:      fmt.Sprintf("Duplicate `// loup:invariant:` text already declared at line %d", prevLn),
						FixHint:      "Keep one canonical invariant comment per file.",
					})
				} else {
					seenInv[normTxt] = inv.Line
				}
			}
		}
		headSHA, _ := repo.HeadSHA(ctx)
		findings := verify.FinalizeFindings(rawFindings, nil, verify.Options{
			BaseRef:    "HEAD",
			CurrentSHA: headSHA,
			Config:     cfg,
		})

		if *format == "json" {
			if err := writeJSON(findings); err != nil {
				fmt.Fprintf(os.Stderr, "loup kb check: %v\n", err)
				return model.ExitRuntimeError
			}
		} else if len(findings) == 0 {
			fmt.Printf("loup kb check: PASS (%d note(s), %d memory record(s), %d code invariant(s) verified, 0 broken links)\n", len(notes), len(memRecs), invTotal)
		} else {
			fmt.Printf("loup kb check: %d issue(s) across %d note(s), %d memory record(s), and %d code invariant(s):\n", len(findings), len(notes), len(memRecs), invTotal)
			for _, f := range findings {
				fmt.Printf("  [%s] %s %s:%d — %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
			}
		}
		if len(findings) == 0 {
			recordCmdUsageEvent(repo, cfg, "kb")
		}
		for _, f := range findings {
			if f.Severity == model.SevBlocker {
				return model.ExitBlocker
			}
		}
		return model.ExitOK

	default:
		fmt.Fprintf(os.Stderr, "loup kb: unknown subcommand %q (expected add | new | list | check | prune | forget | reverify)\n", args[0])
		return model.ExitRuntimeError
	}
}

type codeInvariantEntry struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

func collectCodeInvariants(ctx context.Context, repo *gitrepo.Repo, forScope string) []codeInvariantEntry {
	if repo == nil {
		return nil
	}
	// Fast read-only cache path (<5ms on warm repos) so `loup kb list` (allowlisted in Claude permissions)
	// never triggers a full-repo AST re-scan!
	var files []*astcore.FileFacts
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	if fc := graph.LoadFactsCacheWithSeed(repo.CacheDir(), repo.SharedCacheDir(), astcore.ParserSpecHash(parser)); fc != nil && len(fc.ByContentKey) > 0 {
		dirtyMap, _ := repo.DirtyPaths(ctx)
		seenPath := make(map[string]bool)
		// Parse live dirty files first so newly added/edited `// loup:invariant:` comments show immediately!
		for rel := range dirtyMap {
			relNorm := filepath.ToSlash(rel)
			if seenPath[relNorm] {
				continue
			}
			if raw, rErr := repo.ReadWorkingFile(relNorm); rErr == nil && len(raw) > 0 && len(raw) <= 2*1024*1024 {
				seenPath[relNorm] = true
				if ff, pErr := parser.ParseFile(relNorm, raw); pErr == nil && ff != nil && len(ff.Invariants) > 0 {
					files = append(files, ff)
				}
			}
		}
		for _, ff := range fc.ByContentKey {
			if ff == nil || len(ff.Invariants) == 0 {
				continue
			}
			pNorm := filepath.ToSlash(ff.Path)
			if seenPath[pNorm] {
				continue
			}
			if _, sErr := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(pNorm))); sErr == nil {
				seenPath[pNorm] = true
				files = append(files, ff)
			}
		}
	} else {
		files, _, _, _ = indexRepoFull(ctx, repo, parser, indexOpts{SkipGraph: true, SkipJITWarm: true, SkipSave: true})
	}
	scopeFilter := ""
	if strings.TrimSpace(forScope) != "" {
		scopeFilter = docindex.NormalizeMemoryScope(forScope)
	}
	var out []codeInvariantEntry
	for _, f := range files {
		if f == nil || len(f.Invariants) == 0 {
			continue
		}
		if scopeFilter != "" && !docindex.MemoryScopeMatchesPath(f.Path, scopeFilter) {
			continue
		}
		for _, inv := range f.Invariants {
			out = append(out, codeInvariantEntry{File: f.Path, Line: inv.Line, Text: inv.Text})
		}
	}
	slices.SortFunc(out, func(a, b codeInvariantEntry) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		return cmp.Compare(a.Line, b.Line)
	})
	return out
}

func extractFirstPositionalArg(args []string, valueFlags map[string]bool) (string, []string) {
	var pos string
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			rest = append(rest, a)
			name := strings.TrimLeft(a, "-")
			if !strings.ContainsRune(name, '=') && valueFlags[name] && i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
			continue
		}
		if pos == "" {
			pos = a
		} else {
			rest = append(rest, a)
		}
	}
	return pos, rest
}

func sanitizeKBSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if (r == '-' || r == '_' || r == ' ') && !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func titleFromSlug(slug string) string {
	parts := strings.Split(slug, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

package verify

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// CheckMemoryAnchorStaleness verifies AST-anchored `.loup/memory.jsonl` entries whose anchored file
// was touched in the current diff. Emits `MEMORY_ANCHOR_STALE` (SevAdvisory, AdvisoryOnly: true).
// In `--ci` / commit-range mode, loads `.loup/memory.jsonl` from HeadRef so a PR that updates/reverifies
// the memory in the same commit clears cleanly!
func CheckMemoryAnchorStaleness(ctx context.Context, repo *gitrepo.Repo, headRef string, changedPaths []string, repoFiles []*astcore.FileFacts, pairs []FilePair) []model.Finding {
	return CheckMemoryAnchorStalenessWithRaw(ctx, repo, headRef, changedPaths, repoFiles, pairs, nil)
}

// CheckMemoryAnchorStalenessWithRaw checks both signature drift AND semantic body drift using pre-loaded
// headRawByPath (falling back lazily to repo read for secondary untouched anchors so zero extra I/O occurs).
func CheckMemoryAnchorStalenessWithRaw(ctx context.Context, repo *gitrepo.Repo, headRef string, changedPaths []string, repoFiles []*astcore.FileFacts, pairs []FilePair, headRawByPath map[string][]byte) []model.Finding {
	if repo == nil || len(changedPaths) == 0 {
		return nil
	}
	records := loadMemoryRecordsAtRef(ctx, repo, headRef)
	if len(records) == 0 {
		return nil
	}
	changedSet := make(map[string]bool, len(changedPaths))
	for _, p := range changedPaths {
		changedSet[filepath.ToSlash(p)] = true
	}

	filesByPath := make(map[string]*astcore.FileFacts, len(repoFiles)+len(pairs))
	for _, rf := range repoFiles {
		if rf != nil {
			filesByPath[filepath.ToSlash(rf.Path)] = rf
		}
	}
	for _, pair := range pairs {
		p := filepath.ToSlash(pair.Path)
		if pair.Head != nil {
			filesByPath[p] = pair.Head
		} else {
			delete(filesByPath, p)
		}
	}
	// Synthesize standalone SCIP FileFacts for any anchored non-Core-3 file (Rust/C#/Java/C++) when SCIP is present!
	needSCIP := false
	for _, rec := range records {
		for _, a := range rec.Anchors {
			if fp, _, ok := strings.Cut(a, "#"); ok {
				norm := filepath.ToSlash(fp)
				if changedSet[norm] && filesByPath[norm] == nil {
					needSCIP = true
					break
				}
			}
		}
		if needSCIP {
			break
		}
	}
	if needSCIP && graph.HasSCIPFiles(repo.TopLevel) {
		g := graph.Build(repo.TopLevel, nil)
		for _, sf := range g.SynthesizedFileFacts(filesByPath) {
			filesByPath[filepath.ToSlash(sf.Path)] = sf
		}
	}
	rawLookup := func(fp string) []byte {
		norm := filepath.ToSlash(fp)
		if b, ok := headRawByPath[norm]; ok {
			return b
		}
		if headRef == ":0" {
			b, _ := repo.ShowStagedFile(ctx, norm)
			return b
		}
		if headRef != "" {
			b, _ := repo.ShowFile(ctx, headRef, norm)
			return b
		}
		b, _ := repo.ReadWorkingFile(norm)
		return b
	}

	var out []model.Finding
	for _, rec := range records {
		if len(rec.Anchors) == 0 {
			continue
		}
		touchesAnchor := false
		for _, a := range rec.Anchors {
			if fp, _, ok := strings.Cut(a, "#"); ok && changedSet[filepath.ToSlash(fp)] {
				touchesAnchor = true
				break
			}
		}
		if !touchesAnchor {
			continue
		}
		if stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(rec, filesByPath, rawLookup); stale {
			out = append(out, model.Finding{
				RuleID:       "MEMORY_ANCHOR_STALE",
				Category:     "doc-integrity",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         docindex.MemoryJSONLRelPath,
				Line:         1,
				Message:      fmt.Sprintf("Memory %s (%s): %s — review whether invariant still holds", rec.ID, rec.Scope, reason),
				FixHint:      fmt.Sprintf("Verify the invariant still holds and run `loup kb reverify %s` (or `loup kb forget %s`).", rec.ID, rec.ID),
			})
		}
	}
	return out
}

func loadMemoryRecordsAtRef(ctx context.Context, repo *gitrepo.Repo, headRef string) []model.MemoryRecord {
	if headRef == "" {
		return docindex.LoadMemoryRecords(repo.TopLevel)
	}
	var all []model.MemoryRecord
	if raw, err := repo.ShowFile(ctx, headRef, docindex.MemoryJSONLRelPath); err == nil && len(raw) > 0 {
		all = append(all, docindex.ParseMemoryJSONL(raw)...)
	}
	if raw, err := repo.ShowFile(ctx, headRef, docindex.MemoryMDRelPath); err == nil && len(raw) > 0 {
		all = append(all, docindex.ParseMemoryMD(raw)...)
	}
	return docindex.DeduplicateActiveMemories(all)
}

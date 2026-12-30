package worktree

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// Conflict describes a cross-worktree textual or semantic collision between parallel AI agents.
type Conflict struct {
	Kind          string   `json:"kind"` // direct_file_overlap | contract_consumer_collision | co_change_overlap
	Severity      string   `json:"severity"`
	CurrentFiles  []string `json:"current_files"`
	OtherWorktree string   `json:"other_worktree"`
	OtherBranch   string   `json:"other_branch"`
	OtherFiles    []string `json:"other_files"`
	Message       string   `json:"message"`
}

// CheckConflicts detects textual AND bidirectional semantic cross-worktree collisions across
// active parallel git worktrees using the Export-Only CSR graph (~5 ms, zero compilers needed!).
// defaultBranch should be the repository default branch ref (e.g. "main" or "origin/main") so
// committed branch changes in sibling worktrees are always included alongside uncommitted edits.
func CheckConflicts(ctx context.Context, currentRepo *gitrepo.Repo, defaultBranch string, currentChanges []gitrepo.FileChange, g *graph.Graph, customRules []model.RuleSpec) ([]Conflict, error) {
	return CheckConflictsWithExports(ctx, currentRepo, defaultBranch, currentChanges, nil, g, customRules)
}

// CheckConflictsWithExports refines worktree conflict precision:
//   - Direct overlaps against ONLY committed edits on a stale sibling branch are downgraded to advisory
//     (uncommitted active edits remain blocker).
//   - When changedExports is non-nil, forward contract_consumer_collision only triggers for files with
//     actual exported-signature changes (plus 2-hop traversal across re-export barrels like index.ts/mod.rs).
func CheckConflictsWithExports(ctx context.Context, currentRepo *gitrepo.Repo, defaultBranch string, currentChanges []gitrepo.FileChange, changedExports map[string]bool, g *graph.Graph, customRules []model.RuleSpec) ([]Conflict, error) {
	wts, err := currentRepo.ListWorktrees(ctx)
	if err != nil || len(wts) <= 1 {
		return nil, err
	}

	curFiles := make([]string, 0, len(currentChanges))
	curSet := make(map[string]bool, len(currentChanges))
	for _, ch := range currentChanges {
		curFiles = append(curFiles, ch.Path)
		curSet[ch.Path] = true
		if ch.OldPath != "" && !curSet[ch.OldPath] {
			curFiles = append(curFiles, ch.OldPath)
			curSet[ch.OldPath] = true
		}
	}
	if len(curFiles) == 0 {
		return nil, nil
	}

	var conflicts []Conflict
	curProviders := curFiles
	if changedExports != nil {
		curProviders = nil
		for _, f := range curFiles {
			if changedExports[f] {
				curProviders = append(curProviders, f)
			}
		}
	}
	var curBlast map[string]bool
	if g != nil && len(curProviders) > 0 {
		curBlast = blastWithBarrels(g, curProviders)
	}

	for _, wt := range wts {
		if sameDir(wt.Path, currentRepo.TopLevel) {
			continue
		}
		otherRepo, err := gitrepo.Open(ctx, wt.Path)
		if err != nil {
			continue
		}
		otherBase := resolveOtherWorktreeBase(ctx, otherRepo, defaultBranch)
		otherChanges, err := otherRepo.DiffWorkingTree(ctx, otherBase)
		if err != nil || len(otherChanges) == 0 {
			continue
		}
		otherDirtySet := make(map[string]bool)
		if otherBase == "HEAD" {
			for _, oc := range otherChanges {
				otherDirtySet[oc.Path] = true
			}
		} else if dirty, dErr := otherRepo.DiffWorkingTree(ctx, "HEAD"); dErr == nil {
			for _, dc := range dirty {
				otherDirtySet[dc.Path] = true
			}
		}
		// Ignore sibling worktrees with clean working trees whose branch HEAD is already merged into defaultBranch!
		if len(otherDirtySet) == 0 && defaultBranch != "" && defaultBranch != "HEAD" {
			if otherHead, hErr := otherRepo.HeadSHA(ctx); hErr == nil && otherHead != "" && otherBase == otherHead {
				continue
			}
		}

		otherFiles := make([]string, 0, len(otherChanges))
		otherSet := make(map[string]bool, len(otherChanges))
		for _, oc := range otherChanges {
			otherFiles = append(otherFiles, oc.Path)
			otherSet[oc.Path] = true
			if oc.OldPath != "" && !otherSet[oc.OldPath] {
				otherFiles = append(otherFiles, oc.OldPath)
				otherSet[oc.OldPath] = true
			}
		}

		// 1. Direct File Overlap (blocker for live uncommitted edits; advisory for stale committed-only branch overlap)
		var direct []string
		hasActiveDirtyOverlap := false
		for _, of := range otherFiles {
			if curSet[of] {
				direct = append(direct, of)
				if otherDirtySet[of] {
					hasActiveDirtyOverlap = true
				}
			}
		}
		if len(direct) > 0 {
			slices.Sort(direct)
			sev := "blocker"
			msg := fmt.Sprintf("Direct file overlap with worktree %q (%s): %s", wt.Branch, wt.Path, strings.Join(direct, ", "))
			if !hasActiveDirtyOverlap {
				sev = "advisory"
				msg = fmt.Sprintf("Branch overlap with committed changes in worktree %q (%s, no active uncommitted edits): %s", wt.Branch, wt.Path, strings.Join(direct, ", "))
			}
			conflicts = append(conflicts, Conflict{
				Kind:          "direct_file_overlap",
				Severity:      sev,
				CurrentFiles:  direct,
				OtherWorktree: wt.Path,
				OtherBranch:   wt.Branch,
				OtherFiles:    direct,
				Message:       msg,
			})
		}

		// 2. Bidirectional Semantic Contract-Consumer Collision (Git merges cleanly, code breaks!)
		if g != nil {
			otherProviders := otherFiles
			if changedExports != nil {
				otherProviders = computeOtherExportChangedFiles(ctx, otherRepo, otherBase, otherChanges)
			}
			var otherBlast map[string]bool
			if len(otherProviders) > 0 {
				otherBlast = blastWithBarrels(g, otherProviders)
			}
			var forwardHits []string
			for _, of := range otherFiles {
				if !curSet[of] && curBlast[of] {
					forwardHits = append(forwardHits, of)
				}
			}
			var reverseHits []string
			for _, cf := range curFiles {
				if !otherSet[cf] && otherBlast[cf] {
					reverseHits = append(reverseHits, cf)
				}
			}
			if len(forwardHits) > 0 || len(reverseHits) > 0 {
				slices.Sort(forwardHits)
				forwardHits = slices.Compact(forwardHits)
				slices.Sort(reverseHits)
				reverseHits = slices.Compact(reverseHits)

				affectedCur := reverseHits
				if len(affectedCur) == 0 {
					affectedCur = curFiles
				}
				affectedOther := forwardHits
				if len(affectedOther) == 0 {
					affectedOther = otherFiles
				}
				allHits := append(slices.Clone(forwardHits), reverseHits...)
				slices.Sort(allHits)
				allHits = slices.Compact(allHits)

				conflicts = append(conflicts, Conflict{
					Kind:          "contract_consumer_collision",
					Severity:      "advisory",
					CurrentFiles:  affectedCur,
					OtherWorktree: wt.Path,
					OtherBranch:   wt.Branch,
					OtherFiles:    affectedOther,
					Message:       fmt.Sprintf("Semantic dependency overlap with worktree %q: changes touch direct consumers/providers (%s)", wt.Branch, strings.Join(allHits, ", ")),
				})
			}
		}

		// 3. Symmetric Co-Change Guard Overlap (either side touches Scope while the other touches Target!)
		for _, r := range customRules {
			if r.Kind != model.RuleCoChangeGuard {
				continue
			}
			forward := anyMatches(r.Scope, curFiles) && anyMatches(r.Target, otherFiles)
			reverse := anyMatches(r.Scope, otherFiles) && anyMatches(r.Target, curFiles)
			if forward || reverse {
				conflicts = append(conflicts, Conflict{
					Kind:          "co_change_overlap",
					Severity:      "advisory",
					CurrentFiles:  curFiles,
					OtherWorktree: wt.Path,
					OtherBranch:   wt.Branch,
					OtherFiles:    otherFiles,
					Message:       fmt.Sprintf("Co-change rule %q spans current worktree and %q simultaneously", r.ID, wt.Branch),
				})
			}
		}
	}
	return conflicts, nil
}

func resolveOtherWorktreeBase(ctx context.Context, otherRepo *gitrepo.Repo, defaultBranch string) string {
	if defaultBranch == "" || defaultBranch == "HEAD" {
		return "HEAD"
	}
	otherBranch := otherRepo.CurrentBranch(ctx)
	if otherBranch == defaultBranch {
		return "HEAD"
	}
	if mb, err := otherRepo.MergeBase(ctx, defaultBranch, "HEAD"); err == nil && mb != "" {
		return mb
	}
	return "HEAD"
}

// computeOtherExportChangedFiles mirrors `changedExports` filtering symmetrically on the sibling worktree
// so reverse `contract_consumer_collision` only fires when the sibling actually modified exported signatures.
func computeOtherExportChangedFiles(ctx context.Context, otherRepo *gitrepo.Repo, otherBase string, otherChanges []gitrepo.FileChange) []string {
	if otherRepo == nil || len(otherChanges) == 0 {
		return nil
	}
	parser := astcore.NewParserWithRepo(otherRepo.TopLevel)
	var out []string
	for _, ch := range otherChanges {
		if _, ok := parser.Supports(ch.Path); !ok {
			continue
		}
		var baseFacts, headFacts *astcore.FileFacts
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && otherBase != "" {
			refPath := ch.Path
			if ch.OldPath != "" {
				refPath = ch.OldPath
			}
			if raw, err := otherRepo.ShowFile(ctx, otherBase, refPath); err == nil && len(raw) > 0 {
				baseFacts, _ = parser.ParseFile(refPath, raw)
			}
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			if raw, err := otherRepo.ReadWorkingFile(ch.Path); err == nil && len(raw) > 0 {
				headFacts, _ = parser.ParseFile(ch.Path, raw)
			}
		}
		if worktreeExportsChanged(baseFacts, headFacts) {
			out = append(out, ch.Path)
		}
	}
	return out
}

func worktreeExportsChanged(bf, hf *astcore.FileFacts) bool {
	if bf == nil && hf == nil {
		return false
	}
	collect := func(ff *astcore.FileFacts) map[string]string {
		m := make(map[string]string)
		if ff == nil {
			return m
		}
		for _, s := range ff.Symbols {
			if s.Exported {
				m[s.Kind+":"+s.ParentSym+":"+s.Name] = s.Signature
			}
		}
		return m
	}
	bm, hm := collect(bf), collect(hf)
	if len(bm) != len(hm) {
		return true
	}
	for k, v := range bm {
		if hm[k] != v {
			return true
		}
	}
	return false
}

func sameDir(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func anyMatches(globs, paths []string) bool {
	for _, p := range paths {
		if rules.MatchAnyGlob(globs, p) {
			return true
		}
	}
	return false
}

// blastWithBarrels collects 1-hop dependents plus 2-hop dependents strictly through re-export
// barrel files (index.ts/tsx/js, mod.rs, __init__.py) so barrel re-exports never hide collisions.
func blastWithBarrels(g *graph.Graph, seeds []string) map[string]bool {
	out := make(map[string]bool)
	var barrels []string
	for _, dep := range g.BlastRadius(seeds, 1) {
		out[dep] = true
		if isBarrelFile(dep) {
			barrels = append(barrels, dep)
		}
	}
	if len(barrels) > 0 {
		for _, dep2 := range g.BlastRadius(barrels, 1) {
			out[dep2] = true
		}
	}
	return out
}

func isBarrelFile(p string) bool {
	switch strings.ToLower(filepath.Base(p)) {
	case "index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs", "mod.rs", "lib.rs", "__init__.py":
		return true
	}
	return false
}

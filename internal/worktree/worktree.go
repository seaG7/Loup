package worktree

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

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
	wts, err := currentRepo.ListWorktrees(ctx)
	if err != nil || len(wts) <= 1 {
		return nil, err
	}

	curFiles := make([]string, 0, len(currentChanges))
	curSet := make(map[string]bool, len(currentChanges))
	for _, ch := range currentChanges {
		curFiles = append(curFiles, ch.Path)
		curSet[ch.Path] = true
	}
	if len(curFiles) == 0 {
		return nil, nil
	}

	var curBlast map[string]bool
	if g != nil {
		curBlast = make(map[string]bool)
		for _, imp := range g.BlastRadius(curFiles, 1) {
			curBlast[imp] = true
		}
	}

	var conflicts []Conflict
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

		otherFiles := make([]string, 0, len(otherChanges))
		otherSet := make(map[string]bool, len(otherChanges))
		for _, oc := range otherChanges {
			otherFiles = append(otherFiles, oc.Path)
			otherSet[oc.Path] = true
		}

		// 1. Direct File Overlap (guaranteed textual merge conflict!)
		var direct []string
		for _, of := range otherFiles {
			if curSet[of] {
				direct = append(direct, of)
			}
		}
		if len(direct) > 0 {
			slices.Sort(direct)
			conflicts = append(conflicts, Conflict{
				Kind:          "direct_file_overlap",
				Severity:      "blocker",
				CurrentFiles:  direct,
				OtherWorktree: wt.Path,
				OtherBranch:   wt.Branch,
				OtherFiles:    direct,
				Message:       fmt.Sprintf("Direct file overlap with worktree %q (%s): %s", wt.Branch, wt.Path, strings.Join(direct, ", ")),
			})
		}

		// 2. Bidirectional Semantic Contract-Consumer Collision (Git merges cleanly, code breaks!)
		//    - Forward:  current worktree modifies provider -> other worktree modifies consumer (curBlast[of]).
		//    - Reverse:  other worktree modifies provider   -> current worktree modifies consumer (otherBlast[cf]).
		if g != nil {
			otherBlast := make(map[string]bool)
			for _, imp := range g.BlastRadius(otherFiles, 1) {
				otherBlast[imp] = true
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

func sameDir(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func anyMatches(globs, paths []string) bool {
	for _, p := range paths {
		if rules.MatchAnyGlob(globs, p) {
			return true
		}
	}
	return false
}

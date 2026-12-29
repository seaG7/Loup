package verify

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// BacktestResult reports historical noise rate of a candidate rule across the last N commits.
type BacktestResult struct {
	RuleID         string   `json:"rule_id"`
	CommitsChecked int      `json:"commits_checked"`
	Hits           int      `json:"hits"`
	HitCommits     []string `json:"hit_commits,omitzero"`
}

// BacktestRules replays RuleSpecs in a single shared pass over RecentCommits + DiffRange +
// BatchShowFiles, evaluating boundary_deny against each commit's historical imports.
func BacktestRules(ctx context.Context, repo *gitrepo.Repo, g *graph.Graph, ruleSpecs []model.RuleSpec, lastN int) ([]*BacktestResult, error) {
	if len(ruleSpecs) == 0 {
		return nil, nil
	}
	needExports := false
	needBoundary := false
	needRepoFiles := false
	needRaw := false
	needCST := false
	results := make([]*BacktestResult, len(ruleSpecs))
	for i, r := range ruleSpecs {
		if err := rules.Validate(r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		results[i] = &BacktestResult{RuleID: r.ID}
		if r.Kind == model.RuleCoChangeGuard {
			needExports = true
		}
		switch r.Kind {
		case model.RuleBoundaryDeny, model.RuleBoundaryAllow, model.RuleLayers, model.RuleIndependence, model.RulePublicInterface:
			needBoundary = true
			if len(r.DenyExternal) > 0 {
				needRepoFiles = true
			}
		case model.RuleASTPattern:
			needRaw = true
			needCST = true
		}
	}

	lastN = cmp.Or(lastN, 50)
	commits, err := repo.RecentCommits(ctx, lastN)
	if err != nil {
		return nil, err
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	var overlayBuilder *graph.HistoricalOverlayBuilder
	if needBoundary {
		overlayBuilder = graph.NewHistoricalOverlayBuilder(repo.TopLevel, g, parser)
	}

	type commitOutcome struct {
		checked bool
		hitRule []bool
		sha     string
	}
	outcomes := make([]commitOutcome, len(commits))
	jobs := make(chan int, len(commits))
	for idx := range commits {
		jobs <- idx
	}
	close(jobs)

	workers := min(4, max(1, len(commits)))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			localParser := astcore.NewParserWithRepo(repo.TopLevel)
			for ci := range jobs {
				if ctx.Err() != nil {
					return
				}
				c := commits[ci]
				if c.ParentSHA == "" {
					continue
				}
				changes, err := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
				if err != nil {
					continue
				}
				if needRaw && len(changes) > 200 {
					continue
				}

				changedFiles := make([]string, 0, len(changes))
				var deletedPaths []string
				schemaChanged := make(map[string]bool)
				var batchSpecs []string
				specSeen := make(map[string]bool)
				addSpec := func(spec string) {
					if !specSeen[spec] {
						specSeen[spec] = true
						batchSpecs = append(batchSpecs, spec)
					}
				}

				for _, ch := range changes {
					changedFiles = append(changedFiles, ch.Path)
					l := strings.ToLower(ch.Path)
					if strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".proto") || strings.Contains(l, "openapi.") {
						schemaChanged[ch.Path] = true
					}
					if ch.Kind == gitrepo.ChangeDeleted {
						deletedPaths = append(deletedPaths, ch.Path)
						continue
					}
					if needRaw && matchesAnyBacktestScope(ruleSpecs, ch.Path) {
						addSpec(c.SHA + ":" + ch.Path)
						if ch.Kind != gitrepo.ChangeAdded {
							addSpec(c.ParentSHA + ":" + cmp.Or(ch.OldPath, ch.Path))
						}
					}
					if _, ok := localParser.Supports(ch.Path); !ok {
						continue
					}
					if needExports || needBoundary || needRepoFiles {
						addSpec(c.SHA + ":" + ch.Path)
					}
					if needExports && ch.Kind != gitrepo.ChangeAdded {
						addSpec(c.ParentSHA + ":" + cmp.Or(ch.OldPath, ch.Path))
					}
				}

				blobs := make(map[string][]byte)
				if len(batchSpecs) > 0 {
					if b, bErr := repo.BatchShowFiles(ctx, batchSpecs); bErr == nil {
						blobs = b
					}
				}

				changedExports := make(map[string]bool)
				var parsedHead []*astcore.FileFacts
				rawByPath := make(map[string][]byte)
				addedByPath := make(map[string]map[int]bool)
				var cstByPath map[string]*astcore.ParsedCST
				if needCST {
					cstByPath = make(map[string]*astcore.ParsedCST)
				}
				for _, ch := range changes {
					if ch.Kind == gitrepo.ChangeDeleted {
						continue
					}
					headB, hasHead := blobs[c.SHA+":"+ch.Path]
					if hasHead && needRaw && len(headB) <= 512*1024 && matchesAnyBacktestScope(ruleSpecs, ch.Path) {
						rawByPath[ch.Path] = headB
						var baseB []byte
						if ch.Kind != gitrepo.ChangeAdded {
							baseB = blobs[c.ParentSHA+":"+cmp.Or(ch.OldPath, ch.Path)]
						}
						addedByPath[filepath.ToSlash(ch.Path)] = computeSimpleAddedLineNums(baseB, headB)
						if needCST {
							if cst := astcore.ParseCST(ch.Path, headB); cst != nil {
								cstByPath[filepath.ToSlash(ch.Path)] = cst
							}
						}
					}
					if _, ok := localParser.Supports(ch.Path); !ok || !hasHead {
						continue
					}
					if needBoundary || needExports || needRepoFiles {
						hf, _ := localParser.ParseFile(ch.Path, headB)
						if hf != nil && (needBoundary || needRepoFiles) {
							parsedHead = append(parsedHead, hf)
						}
						if needExports {
							if ch.Kind == gitrepo.ChangeAdded {
								if backtestHasAnyExport(hf) {
									changedExports[ch.Path] = true
								}
							} else if baseB, ok := blobs[c.ParentSHA+":"+cmp.Or(ch.OldPath, ch.Path)]; ok {
								bf, _ := localParser.ParseFile(cmp.Or(ch.OldPath, ch.Path), baseB)
								if backtestExportsChanged(bf, hf) {
									changedExports[ch.Path] = true
								}
							}
						}
					}
				}

				evalGraph := g
				if needBoundary && overlayBuilder != nil && (len(parsedHead) > 0 || len(deletedPaths) > 0) {
					evalGraph = overlayBuilder.OverlayWithDeletes(parsedHead, deletedPaths)
				}

				evalCtx := rules.EvalContext{
					Graph:            evalGraph,
					RepoFiles:        parsedHead,
					ChangedFiles:     changedFiles,
					ChangedExports:   changedExports,
					SchemaChanged:    schemaChanged,
					RawByPath:        rawByPath,
					CSTByPath:        cstByPath,
					AddedLinesByPath: addedByPath,
				}
				hits := make([]bool, len(ruleSpecs))
				for i, r := range ruleSpecs {
					if fs := rules.Evaluate([]model.RuleSpec{r}, evalCtx); len(fs) > 0 {
						hits[i] = true
					}
				}
				for _, cst := range cstByPath {
					cst.Release()
				}
				outcomes[ci] = commitOutcome{
					checked: true,
					hitRule: hits,
					sha:     c.SHA[:min(8, len(c.SHA))],
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, oc := range outcomes {
		if !oc.checked {
			continue
		}
		for i := range ruleSpecs {
			results[i].CommitsChecked++
			if oc.hitRule[i] {
				results[i].Hits++
				results[i].HitCommits = append(results[i].HitCommits, oc.sha)
			}
		}
	}
	return results, nil
}

func backtestHasAnyExport(hf *astcore.FileFacts) bool {
	if hf == nil {
		return false
	}
	for _, s := range hf.Symbols {
		if s.Exported {
			return true
		}
	}
	return false
}

func backtestExportsChanged(bf, hf *astcore.FileFacts) bool {
	if bf == nil || hf == nil {
		return true
	}
	sigKey := func(s astcore.SymbolDecl) string {
		return s.Kind + "\x00" + s.Name + "\x00" + s.Signature
	}
	baseCounts := make(map[string]int)
	for _, s := range bf.Symbols {
		if s.Exported {
			baseCounts[sigKey(s)]++
		}
	}
	headCounts := make(map[string]int)
	for _, s := range hf.Symbols {
		if s.Exported {
			headCounts[sigKey(s)]++
		}
	}
	if len(baseCounts) != len(headCounts) {
		return true
	}
	for k, v := range baseCounts {
		if headCounts[k] != v {
			return true
		}
	}
	return false
}

func matchesAnyBacktestScope(specs []model.RuleSpec, relPath string) bool {
	for _, r := range specs {
		if len(r.Scope) == 0 || rules.MatchAnyGlob(r.Scope, relPath) {
			return true
		}
	}
	return false
}

func computeSimpleAddedLineNums(base, head []byte) map[int]bool {
	hLines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	added := make(map[int]bool, len(hLines))
	if len(base) == 0 {
		for i := range hLines {
			added[i+1] = true
		}
		return added
	}
	baseCounts := make(map[string]int)
	for _, bl := range strings.Split(strings.ReplaceAll(string(base), "\r\n", "\n"), "\n") {
		baseCounts[bl]++
	}
	for i, hl := range hLines {
		if baseCounts[hl] > 0 {
			baseCounts[hl]--
			continue
		}
		added[i+1] = true
	}
	return added
}

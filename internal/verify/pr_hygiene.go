package verify

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// CheckPRHygiene enforces deterministic structural PR hygiene gates (Spec 11 §3.3):
//   - PR_BLOAT_EXCEEDED: behavioral LOC threshold (default advisory 600; blocker only when explicitly configured >0 on StagePR+)
//   - PR_MIXED_CONCERNS: disconnected undirected components in evalGraph across prod code files
//   - PR_WAIVER_BUDGET_EXCEEDED: caps newly introduced `//`/`#`/`--` loup:allow directives per PR (default 5)
func CheckPRHygiene(
	stage ExecutionStage,
	cfg config.Config,
	risk model.RiskSummary,
	evalGraph *graph.Graph,
	pairs []FilePair,
	addedLinesByPath map[string]map[int]string,
	numStatByFile map[string]int,
) []model.Finding {
	var out []model.Finding
	isDraftOrLocal := stage == StageLocal || stage == StageDraftPR

	// 1. PR_BLOAT_EXCEEDED
	bloatLimit := cfg.Verify.MaxBehavioralLOC
	if bloatLimit >= 0 {
		explicitBlocker := bloatLimit > 0
		if bloatLimit == 0 {
			bloatLimit = 600
		}
		if risk.BehavioralLOC > bloatLimit {
			sev := model.SevAdvisory
			advOnly := true
			if explicitBlocker && !isDraftOrLocal {
				sev = model.SevBlocker
				advOnly = false
			}
			topFile := firstLargestChangedFile(pairs, numStatByFile)
			splitHint := buildBloatSplitHint(pairs, numStatByFile)
			out = append(out, model.Finding{
				RuleID:       "PR_BLOAT_EXCEEDED",
				Category:     "pr-hygiene",
				Severity:     sev,
				AdvisoryOnly: advOnly,
				File:         cmp.Or(topFile, "loup.toml"),
				Line:         1,
				Message:      fmt.Sprintf("PR behavioral size is %d LOC (limit %d LOC); large AI diffs raise review blindspots and rework", risk.BehavioralLOC, bloatLimit),
				FixHint:      splitHint,
			})
		}
	}

	// 2. PR_MIXED_CONCERNS (strictly prod code files present as NodeFile vertices in evalGraph, undirected components!)
	domLimit := cfg.Verify.MaxDomainsPerPR
	if domLimit >= 0 && evalGraph != nil {
		if domLimit == 0 {
			domLimit = 4
		}
		var prodFiles []string
		domSet := make(map[string]bool)
		for _, p := range pairs {
			if p.Head == nil || astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
				continue
			}
			if _, ok := evalGraph.FileNodeID(p.Path); !ok {
				continue
			}
			prodFiles = append(prodFiles, p.Path)
			domSet[evalGraph.FileDomain(p.Path)] = true
		}
		if len(domSet) >= domLimit && len(prodFiles) >= 3 {
			comps := countUndirectedComponents(evalGraph, prodFiles)
			if comps >= 3 {
				doms := make([]string, 0, len(domSet))
				for d := range domSet {
					doms = append(doms, d)
				}
				slices.Sort(doms)
				out = append(out, model.Finding{
					RuleID:       "PR_MIXED_CONCERNS",
					Category:     "pr-hygiene",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         prodFiles[0],
					Line:         1,
					Message:      fmt.Sprintf("PR mixes %d disconnected code components across %d domains (%s)", comps, len(doms), strings.Join(doms[:min(5, len(doms))], ", ")),
					FixHint:      "Split unrelated domains into smaller focused PRs so each change can be reviewed and reverted independently.",
				})
			}
		}
	}

	// 3. PR_WAIVER_BUDGET_EXCEEDED (counts new //, #, -- loup:allow directives on string-masked added lines,
	//    exempting docs (.md) and test/fixture files so documenting or unit-testing loup:allow never self-blocks!)
	waiverLimit := 5
	if cfg.Verify.MaxWaiversPerPR != nil {
		waiverLimit = *cfg.Verify.MaxWaiversPerPR
	}
	if waiverLimit > 0 {
		newWaivers := 0
		firstFile := ""
		firstLine := 1
		for rel, lines := range addedLinesByPath {
			if isWaiverBudgetExemptFile(rel) {
				continue
			}
			for ln, text := range lines {
				masked := maskStringLiteralsForDirective(text)
				if m := textLineAllowRe.FindStringSubmatch(masked); len(m) >= 6 {
					reason := strings.TrimSpace(cmp.Or(m[2], m[3], m[4], m[5]))
					if reason != "" {
						newWaivers++
						if firstFile == "" || rel < firstFile || (rel == firstFile && ln < firstLine) {
							firstFile = rel
							firstLine = ln
						}
					}
				}
			}
		}
		if newWaivers > waiverLimit {
			sev := model.SevBlocker
			noInline := true
			if isDraftOrLocal {
				sev = model.SevAdvisory
				noInline = false
			}
			out = append(out, model.Finding{
				RuleID:         "PR_WAIVER_BUDGET_EXCEEDED",
				Category:       "pr-hygiene",
				Severity:       sev,
				NoInlineWaiver: noInline,
				File:           cmp.Or(firstFile, "loup.toml"),
				Line:           max(1, firstLine),
				Message:        fmt.Sprintf("PR adds %d new inline loup:allow waivers (budget: %d); fix root causes instead of suppressing gates", newWaivers, waiverLimit),
				FixHint:        "Resolve underlying findings or capture legacy debt in `.loup/baseline.json` instead of scattering inline waivers.",
			})
		}
	}

	return out
}

func isWaiverBudgetExemptFile(rel string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	if strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".mdx") || strings.HasSuffix(p, ".txt") || strings.HasSuffix(p, ".rst") {
		return true
	}
	if astcore.IsTestFile(rel) || astcore.IsTestHelperFile(rel) {
		return true
	}
	for _, seg := range []string{"/testdata/", "/fixtures/", "/__fixtures__/", "/mocks/", "/examples/"} {
		if strings.Contains("/"+p, seg) {
			return true
		}
	}
	return false
}

// maskStringLiteralsForDirective blanks out quoted string bodies outside `reason="..."`
// so test strings or regex literals mentioning `// loup:allow` inside code do not count as real waivers.
func maskStringLiteralsForDirective(line string) string {
	// If the line starts with a real comment token, preserve it intact so `reason="..."` parses cleanly.
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--") {
		return line
	}
	var b strings.Builder
	b.Grow(len(line))
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				b.WriteByte(' ')
				continue
			}
			if c == '\\' && quote != '`' {
				escaped = true
				b.WriteByte(' ')
				continue
			}
			if c == quote {
				quote = 0
				b.WriteByte(c)
				continue
			}
			b.WriteByte(' ')
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			b.WriteByte(c)
			continue
		}
		// Once we hit an unquoted comment marker, keep the remainder of the line verbatim!
		if (c == '/' && i+1 < len(line) && line[i+1] == '/') ||
			c == '#' ||
			(c == '-' && i+1 < len(line) && line[i+1] == '-') {
			b.WriteString(line[i:])
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

func countUndirectedComponents(g *graph.Graph, files []string) int {
	idByFile := make(map[string]uint32, len(files))
	fileByID := make(map[uint32]string, len(files))
	for _, f := range files {
		if id, ok := g.FileNodeID(f); ok {
			idByFile[f] = id
			fileByID[id] = f
		}
	}
	if len(idByFile) == 0 {
		return 0
	}
	adj := make(map[uint32][]uint32, len(idByFile))
	for _, id := range idByFile {
		for _, e := range g.OutEdges(id, 0) {
			if e.Kind != model.EdgeImports && e.Kind != model.EdgeTypeImports && e.Kind != model.EdgeCalls {
				continue
			}
			target := e.To
			if target < uint32(len(g.Nodes)) {
				tf := g.Nodes[target].File
				if tid, ok := idByFile[tf]; ok && tid != id {
					adj[id] = append(adj[id], tid)
					adj[tid] = append(adj[tid], id)
				}
			}
		}
	}
	visited := make(map[uint32]bool, len(idByFile))
	comps := 0
	for _, id := range idByFile {
		if visited[id] {
			continue
		}
		comps++
		queue := []uint32{id}
		visited[id] = true
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nxt := range adj[cur] {
				if !visited[nxt] {
					visited[nxt] = true
					queue = append(queue, nxt)
				}
			}
		}
	}
	return comps
}

func firstLargestChangedFile(pairs []FilePair, numStat map[string]int) string {
	best := ""
	bestN := -1
	for _, p := range pairs {
		n := numStat[p.Path]
		if n > bestN || (n == bestN && (best == "" || p.Path < best)) {
			best = p.Path
			bestN = n
		}
	}
	return best
}

func buildBloatSplitHint(pairs []FilePair, numStat map[string]int) string {
	type item struct {
		path string
		loc  int
	}
	items := make([]item, 0, len(pairs))
	for _, p := range pairs {
		if astcore.IsTestFile(p.Path) {
			continue
		}
		items = append(items, item{path: p.Path, loc: numStat[p.Path]})
	}
	slices.SortFunc(items, func(a, b item) int {
		if c := cmp.Compare(b.loc, a.loc); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	if len(items) == 0 {
		return "Split the PR into smaller incremental changes."
	}
	top := make([]string, 0, min(3, len(items)))
	for _, it := range items[:min(3, len(items))] {
		if it.loc > 0 {
			top = append(top, fmt.Sprintf("%s (%d LOC)", it.path, it.loc))
		} else {
			top = append(top, it.path)
		}
	}
	return "Consider splitting largest changed areas: " + strings.Join(top, ", ")
}

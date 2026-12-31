package verify

import (
	"context"
	"fmt"
	"path/filepath"

	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

const maxFrontendRouteScanFiles = 400

var (
	clientAPICallRe    = model.NewLazyRegexp(`\b(?:fetch|\$fetch|(?:axios|api|apiClient|http|httpClient|ky)(?:\.(get|post|put|patch|delete|request))?|useSWR|useQuery)\s*(?:<[^>]{1,60}>)?\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_.]*\s*\+\s*)?["'\x60]([^"'\x60]{2,200})["'\x60](\s*\+\s*[A-Za-z_][A-Za-z0-9_.]*)?`)
	clientAPIMultiRe   = model.NewLazyRegexp(`\b(?:fetch|\$fetch|(?:axios|api|apiClient|http|httpClient|ky)(?:\.(?:get|post|put|patch|delete|request))?|useSWR|useQuery)\s*(?:<[^>]{1,60}>)?\s*\(\s*$`)
	fetchMethodOptRe   = model.NewLazyRegexp(`(?i)\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']`)
	fastAPIMountRe     = model.NewLazyRegexp(`\.include_router\s*\([^)]*prefix\s*=\s*["'](/[^"']+)["']`)
	expressMountRe     = model.NewLazyRegexp(`\.use\s*\(\s*["'](/[^"']+)["']\s*,`)
	trpcCallRe         = model.NewLazyRegexp(`\btrpc\.([A-Za-z_][A-Za-z0-9_.]*)\.(?:useQuery|useMutation|query|mutate)\s*\(`)
	routeParamSegRe    = model.NewLazyRegexp(`^(?::[A-Za-z0-9_]+|\{[^}]+\}|\[[^\]]+\]|<[^>]+>|\$\{[^}]+\}|\*.*)$`)
	leadingBaseVarRe   = model.NewLazyRegexp(`^\$\{[^}]+\}(/.*)$`)
)

// CheckFullStackRouteDrift detects frontend client API calls (`fetch`, `axios`, `api.*`, `useSWR`)
// that still reference a backend HTTP route deleted or renamed in this diff.
// Subtracts ALL surviving routes in opts.RepoFiles, skips StageLocal (<150ms budget), caps scan at 400 files,
// and reads HeadRef blobs via BatchShowFiles in --ci mode.
func CheckFullStackRouteDrift(
	ctx context.Context,
	repo *gitrepo.Repo,
	headRef string,
	stage ExecutionStage,
	deletedRoutes map[string]bool,
	astPairs []FilePair,
	repoFiles []*astcore.FileFacts,
	workingFiles []string,
	headRawByPath map[string][]byte,
) []model.Finding {
	return CheckFullStackRouteDriftWithStaged(ctx, repo, headRef, false, stage, deletedRoutes, astPairs, repoFiles, workingFiles, headRawByPath)
}

func CheckFullStackRouteDriftWithStaged(
	ctx context.Context,
	repo *gitrepo.Repo,
	headRef string,
	stagedOnly bool,
	stage ExecutionStage,
	deletedRoutes map[string]bool,
	astPairs []FilePair,
	repoFiles []*astcore.FileFacts,
	workingFiles []string,
	headRawByPath map[string][]byte,
) []model.Finding {
	if len(deletedRoutes) == 0 || stage == StageLocal {
		return nil
	}

	// Build complete surviving route sets (both path-level AND `(METHOD, canonicalPath)`-level)
	// so deleting `DELETE /api/orders` while keeping `GET /api/orders` still catches `apiClient.delete("/api/orders")`!
	changedSet := make(map[string]bool, len(astPairs))
	surviving := make(map[string]bool)
	survivingMethodPath := make(map[string]bool)
	for _, p := range astPairs {
		changedSet[filepath.ToSlash(p.Path)] = true
		if p.Head != nil {
			for _, rt := range p.Head.Routes {
				canon := canonicalizeRoutePath(rt.Path)
				surviving[canon] = true
				meth := strings.ToUpper(strings.TrimSpace(rt.Method))
				if meth == "" {
					meth = "ANY"
				}
				survivingMethodPath[meth+" "+canon] = true
			}
		}
	}
	for _, f := range repoFiles {
		if f == nil || changedSet[filepath.ToSlash(f.Path)] {
			continue
		}
		for _, rt := range f.Routes {
			canon := canonicalizeRoutePath(rt.Path)
			surviving[canon] = true
			meth := strings.ToUpper(strings.TrimSpace(rt.Method))
			if meth == "" {
				meth = "ANY"
			}
			survivingMethodPath[meth+" "+canon] = true
		}
	}

	deletedMethodsByCanon := make(map[string]map[string]bool)
	deletedRawByCanon := make(map[string]string)
	for _, p := range astPairs {
		if p.Base != nil {
			for _, rt := range p.Base.Routes {
				canon := canonicalizeRoutePath(rt.Path)
				meth := strings.ToUpper(strings.TrimSpace(rt.Method))
				if meth == "" {
					meth = "ANY"
				}
				if !survivingMethodPath[meth+" "+canon] && !survivingMethodPath["ANY "+canon] {
					if deletedMethodsByCanon[canon] == nil {
						deletedMethodsByCanon[canon] = make(map[string]bool)
					}
					deletedMethodsByCanon[canon][meth] = true
					if deletedRawByCanon[canon] == "" {
						deletedRawByCanon[canon] = strings.ToLower(rt.Path)
					}
				}
			}
		}
	}

	type deletedRouteSpec struct {
		raw           string
		norm          string
		canon         string
		segments      []string
		pathSurviving bool // true when another HTTP method still serves this path
	}
	var targets []deletedRouteSpec
	targetCanonSeen := make(map[string]bool)
	addTarget := func(rawRt string) {
		norm := normalizeFullStackRoutePath(rawRt)
		if !isEligibleFullStackRoute(norm) {
			return
		}
		canon := canonicalizeRoutePath(rawRt)
		if targetCanonSeen[canon] {
			return
		}
		pathSurv := surviving[canon]
		if pathSurv && len(deletedMethodsByCanon[canon]) == 0 {
			return
		}
		targetCanonSeen[canon] = true
		targets = append(targets, deletedRouteSpec{
			raw:           rawRt,
			norm:          norm,
			canon:         canon,
			segments:      splitRouteSegments(norm),
			pathSurviving: pathSurv,
		})
	}
	for rawRt := range deletedRoutes {
		addTarget(rawRt)
	}
	for canon, rawRt := range deletedRawByCanon {
		if len(deletedMethodsByCanon[canon]) > 0 {
			addTarget(rawRt)
		}
	}
	// Expand sub-router mounts (`app.include_router(r, prefix="/api/v1")` / `app.use("/api/v1", r)`)
	// applying prefixes symmetrically to BOTH surviving routes AND deleted routes (so a live `/api/users/list`
	// mounted under `/api/users` NEVER false-positives when `/list` is deleted from an unrelated router!).
	if mountPrefixes := collectRouterMountPrefixes(ctx, repo, headRef, stagedOnly, astPairs, workingFiles, headRawByPath); len(mountPrefixes) > 0 {
		// Mirror prefixes onto surviving routes first so live mounted routes are protected from Cartesian FPs!
		origSurviving := make([]string, 0, len(surviving))
		for c := range surviving {
			origSurviving = append(origSurviving, c)
		}
		for _, pref := range mountPrefixes {
			for _, c := range origSurviving {
				if strings.HasPrefix(c, "/") && c != "/" && !strings.HasPrefix(c, pref+"/") && c != pref {
					surviving[pref+c] = true
				}
			}
		}
		origSurvMP := make([]string, 0, len(survivingMethodPath))
		for mp := range survivingMethodPath {
			origSurvMP = append(origSurvMP, mp)
		}
		for _, pref := range mountPrefixes {
			for _, mp := range origSurvMP {
				if meth, c, ok := strings.Cut(mp, " "); ok && strings.HasPrefix(c, "/") && c != "/" && !strings.HasPrefix(c, pref+"/") && c != pref {
					survivingMethodPath[meth+" "+pref+c] = true
				}
			}
		}
		for rawRt := range deletedRoutes {
			norm := normalizeFullStackRoutePath(rawRt)
			if !strings.HasPrefix(norm, "/") || norm == "/" {
				continue
			}
			for _, pref := range mountPrefixes {
				if strings.HasPrefix(norm, pref+"/") || norm == pref {
					continue
				}
				fullRt := pref + norm
				addTarget(fullRt)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	slices.SortFunc(targets, func(a, b deletedRouteSpec) int {
		return strings.Compare(a.norm, b.norm)
	})

	// Collect candidate frontend files (prioritize dedicated UI/client roots BEFORE capping at 400 so
	// monorepos with backend-first alphabetical paths never starve frontend callers!).
	candPool := workingFiles
	if stagedOnly && repo != nil {
		if idxFiles, err := repo.ListIndexFiles(ctx); err == nil {
			candPool = idxFiles
		}
	} else if headRef != "" && repo != nil {
		if tree, err := repo.ListTreeFiles(ctx, headRef, ""); err == nil {
			candPool = tree
		}
	}
	var highPri, lowPri []string
	for _, rel := range candPool {
		p := filepath.ToSlash(rel)
		if !isFrontendClientFile(p) || isSlopTestOrFixture(p) {
			continue
		}
		if isHighPriorityFrontendPath(p) {
			highPri = append(highPri, p)
		} else {
			lowPri = append(lowPri, p)
		}
	}
	feFiles := append(highPri, lowPri...)
	scanTruncated := len(feFiles) > maxFrontendRouteScanFiles
	if scanTruncated {
		feFiles = feFiles[:maxFrontendRouteScanFiles]
	}
	if len(feFiles) == 0 {
		return nil
	}

	// Load contents (Staged index `:0:` when stagedOnly, HeadRef BatchShowFiles in --ci; working tree locally)
	contents := make(map[string][]byte, len(feFiles))
	var batchSpecs []string
	var batchPaths []string
	for _, p := range feFiles {
		if raw, ok := headRawByPath[p]; ok && len(raw) > 0 {
			contents[p] = raw
			continue
		}
		if stagedOnly && repo != nil {
			batchSpecs = append(batchSpecs, ":0:"+p)
			batchPaths = append(batchPaths, p)
		} else if headRef != "" && repo != nil {
			batchSpecs = append(batchSpecs, headRef+":"+p)
			batchPaths = append(batchPaths, p)
		} else if repo != nil {
			if raw, err := repo.ReadWorkingFile(p); err == nil && len(raw) > 0 {
				contents[p] = raw
			}
		}
	}
	if len(batchSpecs) > 0 && repo != nil {
		if blobs, err := repo.BatchShowFiles(ctx, batchSpecs); err == nil {
			for i, p := range batchPaths {
				if raw := blobs[batchSpecs[i]]; len(raw) > 0 {
					contents[p] = raw
				}
			}
		}
	}

	sev := model.SevBlocker
	if stage == StageDraftPR {
		sev = model.SevAdvisory
	}

	var findings []model.Finding
	seenHit := make(map[string]bool)
	for _, p := range feFiles {
		raw := contents[p]
		if len(raw) == 0 || isBinary(raw) {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			scanText := line
			isMultilineCall := false
			if clientAPIMultiRe.MatchString(trimmed) && i+1 < len(lines) {
				// Bound strictly to the single balanced `(...)` call starting on line i (never bleeding into sibling calls!)
				scanText = extractBoundedBalancedCall(lines, i, 4)
				isMultilineCall = true
			}
			for _, m := range clientAPICallRe.FindAllStringSubmatch(scanText, -1) {
				if len(m) < 3 {
					continue
				}
				callMethod := strings.ToUpper(strings.TrimSpace(m[1]))
				if callMethod == "" {
					callSpan := scanText
					if !isMultilineCall {
						callSpan = extractBoundedBalancedCall(lines, i, 4)
					}
					if mm := fetchMethodOptRe.FindStringSubmatch(callSpan); len(mm) == 2 {
						callMethod = strings.ToUpper(mm[1])
					}
				}
				urlLit := strings.TrimSpace(m[2])
				hasConcatTail := len(m) >= 4 && strings.TrimSpace(m[3]) != ""
				// Ignore external non-local URLs (`https://...`, `http://...`)!
				if strings.HasPrefix(strings.ToLower(urlLit), "http://") || strings.HasPrefix(strings.ToLower(urlLit), "https://") {
					continue
				}
				if q := strings.IndexAny(urlLit, "?#"); q >= 0 {
					urlLit = urlLit[:q]
				}
				normURL := normalizeFullStackRoutePath(urlLit)
				callSegs := splitRouteSegments(normURL)
				// Handle string concatenation tail `"/api/orders/" + id` ONLY when `+ ident` is actually present!
				if hasConcatTail && strings.HasSuffix(urlLit, "/") && len(callSegs) > 0 {
					callSegs = append(callSegs, ":*")
				}
				if len(callSegs) == 0 {
					continue
				}
				for _, t := range targets {
					if routeSegmentsMatch(t.segments, callSegs) {
						if t.pathSurviving {
							// Another HTTP method still serves this path: require an explicit matching deleted method!
							if callMethod == "" || callMethod == "REQUEST" {
								continue
							}
							dms := deletedMethodsByCanon[t.canon]
							if len(dms) == 0 || (!dms["ANY"] && !dms[callMethod]) {
								continue
							}
						} else if callMethod != "" && callMethod != "REQUEST" {
							if dms := deletedMethodsByCanon[t.canon]; len(dms) > 0 && !dms["ANY"] && !dms[callMethod] {
								continue
							}
						}
						hitKey := fmt.Sprintf("%s:%d:%s", p, i+1, t.norm)
						if seenHit[hitKey] {
							continue
						}
						seenHit[hitKey] = true
						findings = append(findings, model.Finding{
							RuleID:   "FRONTEND_BROKEN_API_ROUTE",
							Category: "prod-integrity",
							Severity: sev,
							File:     p,
							Line:     i + 1,
							Message:  fmt.Sprintf("Frontend API call `%s` targets backend route `%s` that was deleted/renamed in this change", urlLit, t.raw),
							FixHint:  fmt.Sprintf("Update `%s:%d` to call the replacement endpoint or restore route `%s`.", p, i+1, t.raw),
						})
					}
				}
			}
			// tRPC client calls: `trpc.orders.getById.useQuery(...)` -> `/trpc/orders.getById` or `/orders/getById`
			for _, tm := range trpcCallRe.FindAllStringSubmatch(line, -1) {
				if len(tm) < 2 {
					continue
				}
				procPath := "/trpc/" + strings.ToLower(strings.TrimSpace(tm[1]))
				callSegs := splitRouteSegments(procPath)
				for _, t := range targets {
					if routeSegmentsMatch(t.segments, callSegs) {
						hitKey := fmt.Sprintf("%s:%d:%s", p, i+1, t.norm)
						if !seenHit[hitKey] {
							seenHit[hitKey] = true
							findings = append(findings, model.Finding{
								RuleID:   "FRONTEND_BROKEN_API_ROUTE",
								Category: "prod-integrity",
								Severity: sev,
								File:     p,
								Line:     i + 1,
								Message:  fmt.Sprintf("Frontend tRPC call `trpc.%s` targets deleted procedure `%s`", tm[1], t.raw),
								FixHint:  fmt.Sprintf("Update `%s:%d` to call the replacement tRPC procedure.", p, i+1),
							})
						}
					}
				}
			}
		}
	}
	if scanTruncated {
		findings = append(findings, model.Finding{
			RuleID:       "FRONTEND_ROUTE_SCAN_TRUNCATED",
			Category:     "prod-integrity",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         feFiles[0],
			Line:         1,
			Message:      fmt.Sprintf("Frontend route drift scan capped at %d files (repository has more client files)", maxFrontendRouteScanFiles),
			FixHint:      "Verify remaining frontend directories for references to deleted backend routes.",
		})
	}
	return findings
}

func normalizeFullStackRoutePath(p string) string {
	s := strings.ToLower(strings.TrimSpace(p))
	if m := leadingBaseVarRe.FindStringSubmatch(s); len(m) == 2 {
		s = m[1]
	}
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

// canonicalizeRoutePath replaces dynamic path parameter segments (`:id`, `:postId`, `{id}`, `[id]`, `${id}`)
// with `:*` so renaming a parameter name never triggers false route-deletion / frontend-drift findings.
func canonicalizeRoutePath(p string) string {
	norm := normalizeFullStackRoutePath(p)
	if !strings.HasPrefix(norm, "/") {
		return norm
	}
	segs := splitRouteSegments(norm)
	if len(segs) == 0 {
		return "/"
	}
	for i, seg := range segs {
		if routeParamSegRe.MatchString(seg) {
			segs[i] = ":*"
		}
	}
	return "/" + strings.Join(segs, "/")
}

func isHighPriorityFrontendPath(rel string) bool {
	low := "/" + strings.ToLower(filepath.ToSlash(rel))
	for _, seg := range []string{"/frontend/", "/web/", "/client/", "/ui/", "/app/", "/pages/", "/components/", "/hooks/", "/services/", "/api/"} {
		if strings.Contains(low, seg) {
			return true
		}
	}
	return false
}

func splitRouteSegments(p string) []string {
	s := strings.Trim(p, "/")
	if s == "" {
		return nil
	}
	return strings.Split(s, "/")
}

// isEligibleFullStackRoute requires >= 2 literal (non-param) segments OR an `/api/` prefix
// so 1-segment or bare `/:param` sub-router paths never false-positive.
func isEligibleFullStackRoute(norm string) bool {
	if !strings.HasPrefix(norm, "/") {
		return false
	}
	segs := splitRouteSegments(norm)
	if len(segs) == 0 {
		return false
	}
	litCount := 0
	for _, seg := range segs {
		if !routeParamSegRe.MatchString(seg) {
			litCount++
		}
	}
	if strings.HasPrefix(norm, "/api/") && litCount >= 2 {
		return true
	}
	return litCount >= 2
}

func routeSegmentsMatch(routeSegs, callSegs []string) bool {
	if len(routeSegs) == 0 || len(routeSegs) != len(callSegs) {
		return false
	}
	for i := range routeSegs {
		rSeg := routeSegs[i]
		cSeg := callSegs[i]
		if routeParamSegRe.MatchString(rSeg) {
			if cSeg == "" {
				return false
			}
			continue
		}
		if rSeg != cSeg {
			return false
		}
	}
	return true
}

// extractBoundedBalancedCall joins up to `maxLines` starting at `startIdx`, stopping cleanly at the
// matching closing `)` of the first call expression so neighboring `fetch()` calls never bleed methods!
func extractBoundedBalancedCall(lines []string, startIdx, maxLines int) string {
	endIdx := min(len(lines), startIdx+maxLines)
	joined := strings.Join(lines[startIdx:endIdx], " ")
	openPos := strings.IndexByte(joined, '(')
	if openPos < 0 {
		return lines[startIdx]
	}
	depth := 0
	inStr := byte(0)
	for i := openPos; i < len(joined); i++ {
		c := joined[i]
		if inStr != 0 {
			if c == '\\' && i+1 < len(joined) {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inStr = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return joined[:i+1]
			}
		}
	}
	return joined
}

func collectRouterMountPrefixes(ctx context.Context, repo *gitrepo.Repo, headRef string, stagedOnly bool, astPairs []FilePair, workingFiles []string, headRawByPath map[string][]byte) []string {
	seen := make(map[string]bool)
	var out []string
	scanRaw := func(raw []byte) {
		if len(raw) == 0 || len(raw) > 512*1024 {
			return
		}
		text := string(raw)
		for _, re := range []*model.LazyRegexp{fastAPIMountRe, expressMountRe} {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				if len(m) == 2 {
					p := strings.TrimRight(normalizeFullStackRoutePath(m[1]), "/")
					if p != "" && p != "/" && !seen[p] {
						seen[p] = true
						out = append(out, p)
						if len(out) >= 12 {
							return
						}
					}
				}
			}
		}
	}
	for _, p := range astPairs {
		if raw := headRawByPath[filepath.ToSlash(p.Path)]; len(raw) > 0 {
			scanRaw(raw)
		}
	}
	// Scan up to 16 likely backend entrypoint/router files (supports working tree, --staged `:0:`, and --ci `headRef`!)
	var batchSpecs []string
	checked := 0
	for _, rel := range workingFiles {
		if checked >= 16 || len(out) >= 12 {
			break
		}
		base := strings.ToLower(filepath.Base(rel))
		switch base {
		case "main.py", "app.py", "server.py", "router.py", "routes.py", "app.ts", "server.ts", "index.ts", "app.js", "server.js", "routes.ts":
			checked++
			norm := filepath.ToSlash(rel)
			if raw := headRawByPath[norm]; len(raw) > 0 {
				scanRaw(raw)
			} else if repo != nil {
				if stagedOnly {
					batchSpecs = append(batchSpecs, ":0:"+norm)
				} else if headRef != "" {
					batchSpecs = append(batchSpecs, headRef+":"+norm)
				} else if raw, err := repo.ReadWorkingFile(rel); err == nil {
					scanRaw(raw)
				}
			}
		}
	}
	if len(batchSpecs) > 0 && repo != nil {
		if blobs, err := repo.BatchShowFiles(ctx, batchSpecs); err == nil {
			for _, spec := range batchSpecs {
				scanRaw(blobs[spec])
			}
		}
	}
	slices.Sort(out)
	return out
}

func isFrontendClientFile(rel string) bool {
	low := strings.ToLower(rel)
	if strings.Contains("/"+low, "/node_modules/") || strings.Contains("/"+low, "/dist/") ||
		strings.Contains("/"+low, "/build/") || strings.Contains("/"+low, "/.next/") ||
		strings.Contains("/"+low, "/vendor/") {
		return false
	}
	switch strings.ToLower(filepath.Ext(low)) {
	case ".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".astro", ".mjs":
		return true
	}
	return false
}

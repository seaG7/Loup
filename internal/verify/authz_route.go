package verify

import (
	"cmp"
	"fmt"

	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	authTokenRe         = model.NewLazyRegexp(`(?i)\b(requireAuth|authMiddleware|authenticate|jwtAuth|verifyJWT|UseGuards|AuthGuard|protect|login_required|permission_required|PreAuthorize|Secured|Authorize|WithAuth|RequireAuth|AuthRequired|checkAuth|ensureAuth|isAuthenticated|auth_required|require_auth|require_user|get_current_user|requireAdmin|requireRole|requirePermission|withSession|requireSession)\b`)
	publicDecorRe       = model.NewLazyRegexp(`(?i)(?:@(?:Public|SkipAuth|IsPublic|AllowAnonymous|PermitAll|Anonymous)\b|\[AllowAnonymous\b)`)
	routerLevelAuthRe   = model.NewLazyRegexp(`(?i)(?:\.(?:Use|use)\s*\([^)]*(?:auth|jwt|guard|protect|session|token|rbac|acl|login)[^)]*\)|APIRouter\s*\([^)]*dependencies\s*=|before_request\b)`)
	classLevelAuthRe    = model.NewLazyRegexp(`(?m)^[ \t]*(?:@(?:UseGuards|PreAuthorize|Secured|RolesAllowed|login_required)\b|\[Authorize\b)[^\n]*\n(?:[ \t]*(?:@[^\n]*|\[[^\n]*\]|//[^\n]*|#[^\n]*)?\n)*[ \t]*(?:export\s+)?(?:default\s+)?(?:public\s+|abstract\s+)*class\b`)
	publicRoutePrefixes = []string{
		"/health", "/healthz", "/ready", "/readyz", "/live", "/livez",
		"/ping", "/status", "/version", "/metrics",
		"/login", "/signin", "/sign-in", "/signup", "/sign-up", "/register", "/logout", "/signout",
		"/auth/", "/auth", "/forgot-password", "/reset-password", "/verify", "/invite",
		"/webhook", "/webhooks", "/public", "/static", "/assets",
		"/callback", "/oauth", "/docs", "/swagger", "/openapi", "/favicon",
		"/guest", "/lookup", "/catalog", "/products", "/checkout",
		"/track", "/share", "/preview", "/unsubscribe", "/sitemap", "/rss", "/og",
	}
)

// CheckRouteMissingAuthz runs a deterministic cross-route consistency check on newly added HTTP routes.
func CheckRouteMissingAuthz(astPairs []FilePair, headRawByPath map[string][]byte) []model.Finding {
	return CheckRouteMissingAuthzWithBase(astPairs, nil, headRawByPath)
}

// CheckRouteMissingAuthzWithBase checks BOTH:
//  1. Existing routes / router-level auth that lost explicit auth middleware/decorators between Base and Head (works on any file with >=1 route; Advisory ROUTE_AUTHZ_REMOVED), AND
//  2. Newly added routes missing auth in files where >=3 sibling routes (>=80%) enforce auth (Advisory ROUTE_MISSING_AUTHZ_MIDDLEWARE).
func CheckRouteMissingAuthzWithBase(astPairs []FilePair, baseRawByPath, headRawByPath map[string][]byte) []model.Finding {
	var findings []model.Finding

	// Check whether ANY file in this diff newly added router/class-level auth (so moving auth up to a parent router never false-positives!).
	otherFileAddedRouterAuth := false
	if len(baseRawByPath) > 0 {
		for _, p := range astPairs {
			if astcore.IsTestFile(p.Path) || isSlopTestOrFixture(p.Path) {
				continue
			}
			hSrc := strings.ReplaceAll(string(headRawByPath[p.Path]), "\r\n", "\n")
			bSrc := strings.ReplaceAll(string(baseRawByPath[p.Path]), "\r\n", "\n")
			if (routerLevelAuthRe.MatchString(hSrc) && !routerLevelAuthRe.MatchString(bSrc)) ||
				(classLevelAuthRe.MatchString(hSrc) && !classLevelAuthRe.MatchString(bSrc)) {
				otherFileAddedRouterAuth = true
				break
			}
		}
	}

	for _, pair := range astPairs {
		if pair.Head == nil || len(pair.Head.Routes) == 0 || astcore.IsTestFile(pair.Path) || isSlopTestOrFixture(pair.Path) {
			continue
		}
		raw := headRawByPath[pair.Path]
		if len(raw) == 0 {
			continue
		}
		src := strings.ReplaceAll(string(raw), "\r\n", "\n")
		headHasClassAuth := classLevelAuthRe.MatchString(src)

		// Sort all routes by line so each route's scan window is clamped strictly between adjacent routes!
		sortedRoutes := slices.Clone(pair.Head.Routes)
		slices.SortFunc(sortedRoutes, func(a, b astcore.RouteDecl) int {
			if c := cmp.Compare(a.Line, b.Line); c != 0 {
				return c
			}
			return cmp.Compare(a.Path, b.Path)
		})
		lines := strings.Split(src, "\n")

		// Router-level auth applies only when declared BEFORE the first route in the file.
		firstRouteLine := max(1, sortedRoutes[0].Line)
		prefixSrc := strings.Join(lines[:min(firstRouteLine, len(lines))], "\n")
		headHasRouterAuth := routerLevelAuthRe.MatchString(prefixSrc)

		// 1. Base-vs-Head auth removal detection (works on files with >= 1 route!)
		if len(baseRawByPath) > 0 && pair.Base != nil && len(pair.Base.Routes) > 0 && !headHasClassAuth && !headHasRouterAuth && !otherFileAddedRouterAuth {
			if baseRaw := baseRawByPath[pair.Path]; len(baseRaw) > 0 {
				findings = append(findings, checkExistingRouteAuthRemoved(pair, baseRaw, lines, sortedRoutes)...)
			}
		}

		if len(pair.Head.Routes) < 4 || headHasClassAuth || headHasRouterAuth {
			continue
		}

		baseKeys := make(map[string]bool)
		if pair.Base != nil {
			for _, rt := range pair.Base.Routes {
				baseKeys[routeKey(rt)] = true
			}
		}

		type indexedRoute struct {
			rt       astcore.RouteDecl
			winStart int
			winEnd   int
			isAdded  bool
		}
		indexed := make([]indexedRoute, len(sortedRoutes))
		for i, rt := range sortedRoutes {
			prevLine := 0
			for j := i - 1; j >= 0; j-- {
				if sortedRoutes[j].Line < rt.Line {
					prevLine = sortedRoutes[j].Line
					break
				}
			}
			nextLine := len(lines) + 1
			for j := i + 1; j < len(sortedRoutes); j++ {
				if sortedRoutes[j].Line > rt.Line {
					nextLine = sortedRoutes[j].Line
					break
				}
			}
			wStart := max(1, rt.Line-5, prevLine+1)
			wEnd := min(len(lines), rt.Line+5, nextLine-1)
			if wStart > rt.Line {
				wStart = rt.Line
			}
			if wEnd < rt.Line {
				wEnd = rt.Line
			}
			indexed[i] = indexedRoute{
				rt:       rt,
				winStart: wStart,
				winEnd:   wEnd,
				isAdded:  !baseKeys[routeKey(rt)],
			}
		}

		var addedRoutes, siblingRoutes []indexedRoute
		for _, ir := range indexed {
			if ir.isAdded {
				addedRoutes = append(addedRoutes, ir)
			} else {
				siblingRoutes = append(siblingRoutes, ir)
			}
		}
		if len(addedRoutes) == 0 || len(siblingRoutes) < 3 {
			continue
		}

		authedSiblings := 0
		tokenFreq := make(map[string]int)
		for _, ir := range siblingRoutes {
			if tok := findAuthTokenInRange(lines, ir.winStart, ir.winEnd); tok != "" {
				authedSiblings++
				tokenFreq[tok]++
			}
		}
		// Require >= 80% of sibling routes to carry explicit auth middleware/decorator.
		if authedSiblings*5 < len(siblingRoutes)*4 {
			continue
		}
		dominantTok := mostCommonAuthToken(tokenFreq)

		for _, ir := range addedRoutes {
			if isPublicRoutePath(ir.rt.Path) {
				continue
			}
			if findAuthTokenInRange(lines, ir.winStart, ir.winEnd) != "" || hasPublicDecoratorInRange(lines, ir.winStart, ir.winEnd) {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:       "ROUTE_MISSING_AUTHZ_MIDDLEWARE",
				Category:     "agent-sec",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         pair.Path,
				Line:         max(1, ir.rt.Line),
				Message:      fmt.Sprintf("New route `%s %s` has no auth middleware/decorator, unlike %d/%d sibling routes in this file (which use `%s`)", ir.rt.Method, ir.rt.Path, authedSiblings, len(siblingRoutes), dominantTok),
				FixHint:      fmt.Sprintf("Apply `%s` to `%s %s` (or document explicitly if intentionally public).", dominantTok, ir.rt.Method, ir.rt.Path),
			})
		}
	}
	return findings
}

func routeKey(rt astcore.RouteDecl) string {
	return strings.ToUpper(strings.TrimSpace(rt.Method)) + " " + strings.ToLower(strings.TrimSpace(rt.Path))
}

func findAuthTokenInRange(lines []string, startLine, endLine int) string {
	if len(lines) == 0 || startLine <= 0 || endLine < startLine {
		return ""
	}
	s := max(0, startLine-1)
	e := min(len(lines)-1, endLine-1)
	for i := s; i <= e; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if m := authTokenRe.FindStringSubmatch(lines[i]); len(m) >= 2 {
			return m[1]
		}
	}
	return ""
}

func hasPublicDecoratorInRange(lines []string, startLine, endLine int) bool {
	if len(lines) == 0 || startLine <= 0 || endLine < startLine {
		return false
	}
	s := max(0, startLine-1)
	e := min(len(lines)-1, endLine-1)
	for i := s; i <= e; i++ {
		if publicDecorRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func mostCommonAuthToken(freq map[string]int) string {
	best := "auth middleware"
	bestCnt := 0
	for tok, cnt := range freq {
		if cnt > bestCnt || (cnt == bestCnt && tok < best) {
			best = tok
			bestCnt = cnt
		}
	}
	return best
}

func isPublicRoutePath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	if low == "" || low == "/" {
		return true
	}
	for _, pref := range publicRoutePrefixes {
		if low == pref || strings.HasPrefix(low, pref+"/") || strings.Contains(low, pref+"/") || strings.HasSuffix(low, pref) {
			return true
		}
	}
	return false
}

var routeIdentRe = model.NewLazyRegexp(`\b([A-Za-z_][A-Za-z0-9_]{3,})\b`)

func checkExistingRouteAuthRemoved(pair FilePair, baseRaw []byte, headLines []string, headSorted []astcore.RouteDecl) []model.Finding {
	baseSrc := strings.ReplaceAll(string(baseRaw), "\r\n", "\n")
	baseLines := strings.Split(baseSrc, "\n")
	baseSorted := slices.Clone(pair.Base.Routes)
	slices.SortFunc(baseSorted, func(a, b astcore.RouteDecl) int {
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	var findings []model.Finding
	// 1a. Router/class-level auth removed while >=1 non-public route in Head lacks both router-level auth above it and per-route auth
	baseFirstLine := max(1, baseSorted[0].Line)
	basePrefix := strings.Join(baseLines[:min(baseFirstLine, len(baseLines))], "\n")
	if classLevelAuthRe.MatchString(baseSrc) || routerLevelAuthRe.MatchString(basePrefix) {
		for i, rt := range headSorted {
			if isPublicRoutePath(rt.Path) {
				continue
			}
			// Inserting a public route (e.g. /health) above `router.use(auth)` keeps router-level auth active for this route!
			rtPrefix := strings.Join(headLines[:min(max(1, rt.Line), len(headLines))], "\n")
			if routerLevelAuthRe.MatchString(rtPrefix) {
				continue
			}
			wS, wE := clampRouteWindow(headSorted, i, len(headLines))
			if findAuthTokenInRange(headLines, wS, wE) == "" && !hasPublicDecoratorInRange(headLines, wS, wE) {
				findings = append(findings, model.Finding{
					RuleID:       "ROUTE_AUTHZ_REMOVED",
					Category:     "agent-sec",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         pair.Path,
					Line:         max(1, rt.Line),
					Message:      fmt.Sprintf("Router/class-level auth middleware/guard was removed from %s, leaving `%s %s` unprotected", pair.Path, rt.Method, rt.Path),
					FixHint:      "Restore router/class-level auth or apply explicit per-route auth (or `@Public` if intentionally public).",
				})
				return findings
			}
		}
		return findings
	}

	// 1b. Per-route auth removed from an existing route
	type baseAuthRec struct {
		tok   string
		winS  int
		winE  int
	}
	baseByKey := make(map[string]baseAuthRec, len(baseSorted))
	for i, rt := range baseSorted {
		wS, wE := clampRouteWindow(baseSorted, i, len(baseLines))
		if tok := findAuthTokenInRange(baseLines, wS, wE); tok != "" {
			baseByKey[routeKey(rt)] = baseAuthRec{tok: tok, winS: wS, winE: wE}
		}
	}
	for i, rt := range headSorted {
		if isPublicRoutePath(rt.Path) {
			continue
		}
		rec, hadAuth := baseByKey[routeKey(rt)]
		if !hadAuth {
			continue
		}
		wS, wE := clampRouteWindow(headSorted, i, len(headLines))
		if findAuthTokenInRange(headLines, wS, wE) != "" || hasPublicDecoratorInRange(headLines, wS, wE) {
			continue
		}
		// Skip if developer replaced the old auth helper with a custom middleware/decorator identifier!
		if routeWindowAddedCustomMiddleware(baseLines, rec.winS, rec.winE, headLines, wS, wE) {
			continue
		}
		findings = append(findings, model.Finding{
			RuleID:       "ROUTE_AUTHZ_REMOVED",
			Category:     "agent-sec",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         pair.Path,
			Line:         max(1, rt.Line),
			Message:      fmt.Sprintf("Auth middleware/decorator `%s` was removed from existing route `%s %s`", rec.tok, rt.Method, rt.Path),
			FixHint:      fmt.Sprintf("Restore `%s` on `%s %s` or mark the route `@Public` / `// loup:allow ROUTE_AUTHZ_REMOVED` if intentionally made public.", rec.tok, rt.Method, rt.Path),
		})
	}
	return findings
}

func clampRouteWindow(sorted []astcore.RouteDecl, idx, totalLines int) (int, int) {
	rt := sorted[idx]
	prevLine := 0
	for j := idx - 1; j >= 0; j-- {
		if sorted[j].Line < rt.Line {
			prevLine = sorted[j].Line
			break
		}
	}
	nextLine := totalLines + 1
	for j := idx + 1; j < len(sorted); j++ {
		if sorted[j].Line > rt.Line {
			nextLine = sorted[j].Line
			break
		}
	}
	wS := max(1, rt.Line-5, prevLine+1)
	wE := min(totalLines, rt.Line+5, nextLine-1)
	if wS > rt.Line {
		wS = rt.Line
	}
	if wE < rt.Line {
		wE = rt.Line
	}
	return wS, wE
}

func routeWindowAddedCustomMiddleware(baseLines []string, bS, bE int, headLines []string, hS, hE int) bool {
	extractIdents := func(lines []string, s, e int) map[string]bool {
		out := make(map[string]bool)
		for i := max(0, s-1); i <= min(len(lines)-1, e-1); i++ {
			for _, m := range routeIdentRe.FindAllStringSubmatch(lines[i], -1) {
				if len(m) >= 2 {
					out[m[1]] = true
				}
			}
		}
		return out
	}
	baseIDs := extractIdents(baseLines, bS, bE)
	headIDs := extractIdents(headLines, hS, hE)
	for id := range headIDs {
		if baseIDs[id] {
			continue
		}
		low := strings.ToLower(id)
		if strings.Contains(low, "auth") || strings.Contains(low, "guard") || strings.Contains(low, "session") ||
			strings.Contains(low, "token") || strings.Contains(low, "role") || strings.Contains(low, "perm") ||
			strings.Contains(low, "tenant") || strings.Contains(low, "middleware") || strings.Contains(low, "protect") ||
			strings.Contains(low, "verify") || strings.Contains(low, "policy") {
			return true
		}
	}
	return false
}

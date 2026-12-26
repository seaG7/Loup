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

// CheckRouteMissingAuthz runs a deterministic cross-route consistency check on newly added HTTP routes:
// if a file already has >=3 sibling routes, >=80% of them apply a recognized auth middleware/decorator,
// no router/class-level auth middleware covers the route block, and a new non-public route omits auth
// within its clamped `(prevRouteLine, nextRouteLine)` window, emits AdvisoryOnly ROUTE_MISSING_AUTHZ_MIDDLEWARE.
func CheckRouteMissingAuthz(astPairs []FilePair, headRawByPath map[string][]byte) []model.Finding {
	var findings []model.Finding
	for _, pair := range astPairs {
		if pair.Head == nil || len(pair.Head.Routes) < 4 || astcore.IsTestFile(pair.Path) || isSlopTestOrFixture(pair.Path) {
			continue
		}
		raw := headRawByPath[pair.Path]
		if len(raw) == 0 {
			continue
		}
		src := strings.ReplaceAll(string(raw), "\r\n", "\n")
		if classLevelAuthRe.MatchString(src) {
			continue
		}

		// Sort all routes by line so each route's scan window is clamped strictly between adjacent routes!
		sortedRoutes := slices.Clone(pair.Head.Routes)
		slices.SortFunc(sortedRoutes, func(a, b astcore.RouteDecl) int {
			if c := cmp.Compare(a.Line, b.Line); c != 0 {
				return c
			}
			return cmp.Compare(a.Path, b.Path)
		})
		lines := strings.Split(src, "\n")

		// Router-level auth applies only when declared BEFORE the first route in the file
		// (prevents a separate sub-router `.use(auth)` at the bottom of the file from blinding routes above!).
		firstRouteLine := max(1, sortedRoutes[0].Line)
		prefixSrc := strings.Join(lines[:min(firstRouteLine, len(lines))], "\n")
		if routerLevelAuthRe.MatchString(prefixSrc) {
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
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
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

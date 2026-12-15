package verify

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	authTokenRe = regexp.MustCompile(`(?i)\b(requireAuth|authMiddleware|authenticate|jwtAuth|verifyJWT|UseGuards|AuthGuard|protect|login_required|permission_required|PreAuthorize|Secured|Authorize|WithAuth|RequireAuth|AuthRequired|checkAuth|ensureAuth|isAuthenticated|auth_required|require_auth|require_user|get_current_user|requireAdmin|requireRole|requirePermission|withSession|requireSession)\b`)
	routerLevelAuthRe = regexp.MustCompile(`(?i)(?:\.(?:Use|use)\s*\([^)]*(?:auth|jwt|guard|protect|session|token|rbac|acl|login)[^)]*\)|APIRouter\s*\([^)]*dependencies\s*=|before_request\b)`)
	classLevelAuthRe  = regexp.MustCompile(`(?m)^[ \t]*(?:@(?:UseGuards|PreAuthorize|Secured|RolesAllowed|login_required)\b|\[Authorize\b)[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:export\s+)?(?:public\s+)?class\b`)
	publicRoutePrefixes = []string{
		"/health", "/healthz", "/ready", "/readyz", "/live", "/livez",
		"/ping", "/status", "/version", "/metrics",
		"/login", "/signin", "/sign-in", "/signup", "/sign-up", "/register", "/logout", "/signout",
		"/auth/", "/auth", "/forgot-password", "/reset-password", "/verify", "/invite",
		"/webhook", "/webhooks", "/public", "/static", "/assets",
		"/callback", "/oauth", "/docs", "/swagger", "/openapi", "/favicon",
	}
)

// CheckRouteMissingAuthz runs a deterministic cross-route consistency check on newly added HTTP routes:
// if a file already has >=3 sibling routes, >=80% of them apply a recognized auth middleware/decorator,
// no router/class-level auth middleware covers the whole file, and a new non-public route omits auth
// within a +-6 line window, emits AdvisoryOnly ROUTE_MISSING_AUTHZ_MIDDLEWARE.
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
		// Router-level or class-level auth covers all routes in this file -> 0% FP skip!
		if routerLevelAuthRe.MatchString(src) || classLevelAuthRe.MatchString(src) {
			continue
		}

		baseKeys := make(map[string]bool)
		if pair.Base != nil {
			for _, rt := range pair.Base.Routes {
				baseKeys[routeKey(rt)] = true
			}
		}

		var addedRoutes, siblingRoutes []astcore.RouteDecl
		for _, rt := range pair.Head.Routes {
			if baseKeys[routeKey(rt)] {
				siblingRoutes = append(siblingRoutes, rt)
			} else {
				addedRoutes = append(addedRoutes, rt)
			}
		}
		if len(addedRoutes) == 0 || len(siblingRoutes) < 3 {
			continue
		}

		lines := strings.Split(src, "\n")
		authedSiblings := 0
		tokenFreq := make(map[string]int)
		for _, rt := range siblingRoutes {
			if tok := findAuthTokenNearLine(lines, rt.Line, 6); tok != "" {
				authedSiblings++
				tokenFreq[tok]++
			}
		}
		// Require >= 80% of sibling routes to carry explicit auth middleware/decorator.
		if authedSiblings*5 < len(siblingRoutes)*4 {
			continue
		}
		dominantTok := mostCommonAuthToken(tokenFreq)

		for _, rt := range addedRoutes {
			if isPublicRoutePath(rt.Path) {
				continue
			}
			if findAuthTokenNearLine(lines, rt.Line, 6) != "" {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:       "ROUTE_MISSING_AUTHZ_MIDDLEWARE",
				Category:     "agent-sec",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         pair.Path,
				Line:         max(1, rt.Line),
				Message:      fmt.Sprintf("New route `%s %s` has no auth middleware/decorator, unlike %d/%d sibling routes in this file (which use `%s`)", rt.Method, rt.Path, authedSiblings, len(siblingRoutes), dominantTok),
				FixHint:      fmt.Sprintf("Apply `%s` to `%s %s` (or document explicitly if intentionally public).", dominantTok, rt.Method, rt.Path),
			})
		}
	}
	return findings
}

func routeKey(rt astcore.RouteDecl) string {
	return strings.ToUpper(strings.TrimSpace(rt.Method)) + " " + strings.ToLower(strings.TrimSpace(rt.Path))
}

func findAuthTokenNearLine(lines []string, lineNum, radius int) string {
	if lineNum <= 0 || len(lines) == 0 {
		return ""
	}
	start := max(0, lineNum-1-radius)
	end := min(len(lines)-1, lineNum-1+radius)
	for i := start; i <= end; i++ {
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

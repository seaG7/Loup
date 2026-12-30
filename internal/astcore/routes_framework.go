package astcore

import (
	"bytes"
	"path/filepath"

	"github.com/seaG7/Loup/internal/model"
	"strings"
)

var (
	nestControllerRe   = model.NewLazyRegexp(`@Controller\s*\(\s*(?:(?:['"]([^'"]*)['"])|\{\s*[^}]*\bpath\s*:\s*['"]([^'"]*)['"][^}]*\})?\s*\)`)
	nestVerbRe         = model.NewLazyRegexp(`@(Get|Post|Put|Patch|Delete|Head|Options|All)\s*\(\s*(?:['"]([^'"]*)['"])?\s*\)`)
	tsClassDeclRe      = model.NewLazyRegexp(`^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\b`)
	honoRouteRe        = model.NewLazyRegexp(`\b(?:app|hono|router|route|fastify|elysia|v\d+)\.(get|post|put|patch|delete|options|head|all)\s*\(\s*['"` + "`" + `](/[^'"` + "`" + `$]*)['"` + "`" + `]\s*,`)
	springBaseRe       = model.NewLazyRegexp(`@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"([^"]*)"`)
	springVerbRe       = model.NewLazyRegexp(`@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:(?:(?:value|path)\s*=\s*)?"([^"]*)"[^)]*)?\)`)
	aspnetRouteRe      = model.NewLazyRegexp(`\[Route\s*\(\s*"([^"]*)"`)
	aspnetVerbRe       = model.NewLazyRegexp(`\[Http(Get|Post|Put|Patch|Delete|Head|Options)(?:\s*\(\s*"([^"]*)"[^)]*\))?\s*\]`)
	aspnetMinimalRe    = model.NewLazyRegexp(`\.\s*Map(Get|Post|Put|Patch|Delete|Methods)\s*\(\s*"(/[^"]*)"`)
	nextAppRoutePathRe = model.NewLazyRegexp(`(?:^|/)app/(?:(.+)/)?route\.(?:[cm]?[jt]sx?)$`)
)

// extractFrameworkRoutes supplements built-in and universal AST parsers with modern web framework route
// conventions (Next.js App Router, NestJS, Hono, Java Spring, C# ASP.NET) without bloating ts_parser.go.
func extractFrameworkRoutes(ff *FileFacts, src []byte) {
	if ff == nil || len(src) == 0 || IsTestFile(ff.Path) {
		return
	}
	seen := make(map[string]bool, len(ff.Routes)+8)
	for _, r := range ff.Routes {
		seen[strings.ToUpper(r.Method)+" "+r.Path] = true
	}
	addRoute := func(method, routePath, handler string, line int) {
		method = strings.ToUpper(strings.TrimSpace(method))
		routePath = normalizeFrameworkRoutePath(routePath)
		if routePath == "" || !strings.HasPrefix(routePath, "/") {
			return
		}
		key := method + " " + routePath
		if seen[key] {
			return
		}
		seen[key] = true
		ff.Routes = append(ff.Routes, RouteDecl{Method: method, Path: routePath, Handler: strings.TrimSpace(handler), Line: line})
	}

	normPath := strings.ReplaceAll(filepath.ToSlash(ff.Path), `\`, "/")
	// Fast byte pre-checks skip line-by-line splitting & regexes on ~95% of non-router files!
	switch ff.Lang {
	case LangTypeScript, LangTSX, LangJavaScript:
		isNextRoute := nextAppRoutePathRe.MatchString(normPath)
		hasDecorOrHono := bytes.Contains(src, []byte("@Controller")) ||
			bytes.Contains(src, []byte("@Get")) || bytes.Contains(src, []byte("@Post")) ||
			bytes.Contains(src, []byte("@Put")) || bytes.Contains(src, []byte("@Patch")) ||
			bytes.Contains(src, []byte("@Delete")) || bytes.Contains(src, []byte("@Head")) ||
			bytes.Contains(src, []byte("@Options")) || bytes.Contains(src, []byte("@All")) ||
			bytes.Contains(src, []byte(".get(")) || bytes.Contains(src, []byte(".post(")) ||
			bytes.Contains(src, []byte(".put(")) || bytes.Contains(src, []byte(".patch(")) ||
			bytes.Contains(src, []byte(".delete(")) || bytes.Contains(src, []byte(".head(")) ||
			bytes.Contains(src, []byte(".options(")) || bytes.Contains(src, []byte(".all("))
		if !isNextRoute && !hasDecorOrHono {
			return
		}
	case "java", "kotlin":
		if !bytes.Contains(src, []byte("Mapping")) {
			return
		}
	case "c_sharp", "csharp":
		if !bytes.Contains(src, []byte("[Route")) && !bytes.Contains(src, []byte("[Http")) && !bytes.Contains(src, []byte(".Map")) {
			return
		}
	default:
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")

	switch ff.Lang {
	case LangTypeScript, LangTSX, LangJavaScript:
		// 1. Next.js App Router (`app/route.{ts,js}` and `app/api/**/route.{ts,js}`): strip route groups `(group)`
		if m := nextAppRoutePathRe.FindStringSubmatch(normPath); len(m) >= 2 {
			routePath := stripNextJSRouteGroups("/" + strings.TrimPrefix(m[1], "/"))
			for _, sym := range ff.Symbols {
				if !sym.Exported {
					continue
				}
				switch sym.Name {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
					addRoute(sym.Name, routePath, sym.Name, sym.StartLine)
				}
			}
		}
		// 2. NestJS (`@Controller('users')` / `@Controller({ path: 'users' })` + `@Get(':id')`) & Hono/Express
		isJSX := ff.Lang == LangTSX || strings.HasSuffix(strings.ToLower(normPath), ".jsx")
		hasBackendRouterImport := fileHasBackendRouterImport(ff)
		ctrlBase := ""
		pendingCtrl := false
		for i, raw := range lines {
			code := stripFrameworkLineComment(ff.Lang, raw)
			if cm := nestControllerRe.FindStringSubmatch(code); len(cm) >= 3 {
				ctrlBase = cm[1]
				if ctrlBase == "" {
					ctrlBase = cm[2]
				}
				pendingCtrl = true
			} else if tsClassDeclRe.MatchString(code) {
				if !pendingCtrl {
					ctrlBase = ""
				}
				pendingCtrl = false
			}
			if vm := nestVerbRe.FindStringSubmatch(code); len(vm) >= 2 {
				sub := ""
				if len(vm) >= 3 {
					sub = vm[2]
				}
				handler := ""
				for _, sym := range ff.Symbols {
					if sym.Kind == "method" && sym.StartLine > i+1 && sym.StartLine <= i+6 {
						if sym.ParentSym != "" {
							handler = sym.ParentSym + "." + sym.Name
						} else {
							handler = sym.Name
						}
						break
					}
				}
				addRoute(vm[1], joinRoutePaths(ctrlBase, sub), handler, i+1)
			}
			if !isJSX {
				for _, hm := range honoRouteRe.FindAllStringSubmatch(code, -1) {
					if len(hm) < 3 {
						continue
					}
					// Skip HTTP client calls with object config 2nd arg (e.g. `app.post('/x', { headers })`)
					// unless the file explicitly imports a backend router framework!
					if !hasBackendRouterImport && strings.Contains(code, ", {") {
						continue
					}
					addRoute(hm[1], hm[2], "", i+1)
				}
			}
		}

	case "java", "kotlin":
		base := ""
		for i, raw := range lines {
			code := stripFrameworkLineComment(ff.Lang, raw)
			if bm := springBaseRe.FindStringSubmatch(code); len(bm) >= 2 {
				if base == "" {
					base = bm[1]
				} else {
					addRoute("ANY", joinRoutePaths(base, bm[1]), "", i+1)
				}
			}
			if vm := springVerbRe.FindStringSubmatch(code); len(vm) >= 2 {
				sub := ""
				if len(vm) >= 3 {
					sub = vm[2]
				}
				addRoute(vm[1], joinRoutePaths(base, sub), "", i+1)
			}
		}

	case "c_sharp", "csharp":
		controllerSlug := inferASPNetControllerSlug(ff)
		base := ""
		for i, raw := range lines {
			code := stripFrameworkLineComment(ff.Lang, raw)
			if bm := aspnetRouteRe.FindStringSubmatch(code); len(bm) >= 2 {
				base = replaceControllerToken(bm[1], controllerSlug)
			}
			if vm := aspnetVerbRe.FindStringSubmatch(code); len(vm) >= 2 {
				sub := ""
				if len(vm) >= 3 {
					sub = replaceControllerToken(vm[2], controllerSlug)
				}
				addRoute(vm[1], joinRoutePaths(base, sub), "", i+1)
			}
			for _, mm := range aspnetMinimalRe.FindAllStringSubmatch(code, -1) {
				if len(mm) >= 3 {
					meth := mm[1]
					if strings.EqualFold(meth, "Methods") {
						meth = "ANY"
					}
					addRoute(meth, mm[2], "", i+1)
				}
			}
		}
	}
}

func stripNextJSRouteGroups(p string) string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if len(seg) >= 3 && seg[0] == '(' && seg[len(seg)-1] == ')' {
			continue
		}
		out = append(out, seg)
	}
	res := strings.Join(out, "/")
	if res == "" {
		return "/"
	}
	return res
}

func replaceControllerToken(s, slug string) string {
	if slug == "" || !strings.Contains(s, "[") {
		return s
	}
	const token = "[controller]"
	low := asciiLowerString(s)
	idx := strings.Index(low, token)
	if idx < 0 {
		return s
	}
	var b strings.Builder
	pos := 0
	for {
		rel := strings.Index(low[pos:], token)
		if rel < 0 {
			b.WriteString(s[pos:])
			break
		}
		b.WriteString(s[pos : pos+rel])
		b.WriteString(slug)
		pos += rel + len(token)
	}
	return b.String()
}

func inferASPNetControllerSlug(ff *FileFacts) string {
	if ff != nil {
		for _, s := range ff.Symbols {
			if (s.Kind == "class" || s.Kind == "type") && strings.HasSuffix(s.Name, "Controller") && len(s.Name) > len("Controller") {
				return strings.ToLower(strings.TrimSuffix(s.Name, "Controller"))
			}
		}
	}
	return ""
}

func joinRoutePaths(base, sub string) string {
	b := strings.Trim(strings.TrimSpace(base), "/")
	s := strings.Trim(strings.TrimSpace(sub), "/")
	switch {
	case b == "" && s == "":
		return "/"
	case b == "":
		return "/" + s
	case s == "":
		return "/" + b
	default:
		return "/" + b + "/" + s
	}
}

func normalizeFrameworkRoutePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

func stripFrameworkLineComment(lang Language, line string) string {
	if tail := findLineCommentTail(lang, line); tail != "" {
		return line[:len(line)-len(tail)]
	}
	return line
}

func fileHasBackendRouterImport(ff *FileFacts) bool {
	if ff == nil {
		return false
	}
	for _, imp := range ff.Imports {
		t := strings.ToLower(strings.TrimSpace(imp.Target))
		switch t {
		case "express", "fastify", "hono", "koa", "@koa/router", "koa-router", "elysia", "itty-router", "polka", "restify", "hyper-express":
			return true
		}
		if strings.HasPrefix(t, "hono/") || strings.HasPrefix(t, "@hono/") || strings.HasPrefix(t, "fastify/") || strings.HasPrefix(t, "@nestjs/") {
			return true
		}
	}
	return false
}

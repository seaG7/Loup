package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
)

// generateCSTDiffMutants generates CST-valid diff mutants for TS/JS, Python, Rust, Java, and C#
// via Layer-2 astcore.ParseCST (zero string/comment/type-annotation corruption; supports Python
// `True`/`False`, `and`/`or`, `is`/`is not`, and comparison/logical operators across languages!).
func generateCSTDiffMutants(relPath string, baseSrc, headSrc []byte, limit int) []Mutant {
	headNorm := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	added := diffAddedLines(strings.ReplaceAll(string(baseSrc), "\r\n", "\n"), headNorm)
	if len(added) == 0 {
		return nil
	}
	src := []byte(headNorm)
	cst := astcore.ParseCST(relPath, src)
	if cst == nil || cst.Tree == nil || cst.Tree.RootNode() == nil {
		return nil
	}
	defer cst.Release()

	lang := cst.Lang
	ext := strings.ToLower(filepath.Ext(relPath))
	var mutants []Mutant
	usedLines := make(map[int]bool)

	addMut := func(startByte, endByte uint32, line int, desc, replacement string) {
		if len(mutants) >= limit || usedLines[line] {
			return
		}
		if _, isAdded := added[line]; !isAdded {
			return
		}
		sb, eb := int(startByte), int(endByte)
		if sb < 0 || eb <= sb || eb > len(src) {
			return
		}
		orig := string(src[sb:eb])
		if orig == replacement || strings.Contains(orig, "\n") {
			return
		}
		patched := make([]byte, 0, len(src)-(eb-sb)+len(replacement))
		patched = append(patched, src[:sb]...)
		patched = append(patched, []byte(replacement)...)
		patched = append(patched, src[eb:]...)
		usedLines[line] = true
		mutants = append(mutants, Mutant{
			File:        relPath,
			Line:        line,
			Original:    strings.TrimSpace(orig),
			Mutated:     strings.TrimSpace(replacement),
			MutatedSrc:  patched,
			Description: desc,
		})
	}

	gts.Walk(cst.Tree.RootNode(), func(n *gts.Node, _ int) gts.WalkAction {
		if len(mutants) >= limit {
			return gts.WalkStop
		}
		if n.IsError() || n.IsMissing() {
			return gts.WalkSkipChildren
		}
		k := n.Type(lang)
		// Never mutate comments, strings, imports, or type annotations!
		switch k {
		case "comment", "line_comment", "block_comment",
			"string", "string_literal", "raw_string_literal", "template_string",
			"import_statement", "import_declaration", "import_from_statement", "use_declaration",
			"type_annotation", "type_alias_declaration", "interface_declaration":
			return gts.WalkSkipChildren
		}
		ln := int(n.StartPoint().Row) + 1
		if _, isAdded := added[ln]; !isAdded {
			return gts.WalkContinue
		}

		// 1. Boolean literals (JS/TS/Rust/Java/C# `true`/`false`, Python `True`/`False`)
		switch k {
		case "true":
			if ext == ".py" {
				addMut(n.StartByte(), n.EndByte(), ln, "True -> False", "False")
			} else {
				addMut(n.StartByte(), n.EndByte(), ln, "true -> false", "false")
			}
			return gts.WalkSkipChildren
		case "false":
			if ext == ".py" {
				addMut(n.StartByte(), n.EndByte(), ln, "False -> True", "True")
			} else {
				addMut(n.StartByte(), n.EndByte(), ln, "false -> true", "true")
			}
			return gts.WalkSkipChildren
		case "boolean_literal":
			txt := strings.TrimSpace(n.Text(src))
			if txt == "true" {
				addMut(n.StartByte(), n.EndByte(), ln, "true -> false", "false")
				return gts.WalkSkipChildren
			} else if txt == "false" {
				addMut(n.StartByte(), n.EndByte(), ln, "false -> true", "true")
				return gts.WalkSkipChildren
			}
		}

		// 2. Binary / boolean / comparison operator flips
		switch k {
		case "binary_expression", "boolean_operator", "comparison_operator":
			for i := range n.ChildCount() {
				ch := n.Child(i)
				if ch.IsNamed() {
					continue
				}
				op := strings.TrimSpace(ch.Text(src))
				if flipped, ok := flipCSTOperator(op); ok {
					addMut(ch.StartByte(), ch.EndByte(), ln, op+" -> "+flipped, flipped)
					break
				}
			}
		}
		return gts.WalkContinue
	})
	return mutants
}

func flipCSTOperator(op string) (string, bool) {
	switch op {
	case "===":
		return "!==", true
	case "!==":
		return "===", true
	case "==":
		return "!=", true
	case "!=":
		return "==", true
	case "<=":
		return "<", true
	case ">=":
		return ">", true
	case "<":
		return "<=", true
	case ">":
		return ">=", true
	case "&&":
		return "||", true
	case "||":
		return "&&", true
	case "and":
		return "or", true
	case "or":
		return "and", true
	case "is":
		return "is not", true
	case "is not":
		return "is", true
	}
	return "", false
}

// linkNodeModulesIntoWorktree creates a read-only symlink to repoRoot/node_modules inside tmpDir
// when JS/TS mutants are present so ESM Vitest / pnpm resolution works cleanly without copying gigabytes.
func linkNodeModulesIntoWorktree(repoRoot, tmpDir string) {
	srcNM := filepath.Join(repoRoot, "node_modules")
	dstNM := filepath.Join(tmpDir, "node_modules")
	if info, err := os.Stat(srcNM); err == nil && info.IsDir() {
		if _, exists := os.Lstat(dstNM); os.IsNotExist(exists) {
			_ = os.Symlink(srcNM, dstNM)
		}
	}
}

// findRustCrateNameForFile walks upward from relFile inside workDir to find the nearest Cargo.toml
// `[package].name` so Rust workspace mutations run `cargo test -p <crate> --lib` instead of the whole workspace!
func findRustCrateNameForFile(workDir, relFile string) string {
	cur := path.Dir(filepath.ToSlash(relFile))
	for {
		dir := workDir
		if cur != "." && cur != "" {
			dir = filepath.Join(workDir, filepath.FromSlash(cur))
		}
		raw, err := os.ReadFile(filepath.Join(dir, "Cargo.toml"))
		if err == nil {
			var cargo struct {
				Package struct {
					Name string `toml:"name"`
				} `toml:"package"`
			}
			if toml.Unmarshal(raw, &cargo) == nil && strings.TrimSpace(cargo.Package.Name) != "" {
				return strings.TrimSpace(cargo.Package.Name)
			}
		}
		if cur == "." || cur == "" {
			break
		}
		cur = path.Dir(cur)
	}
	return ""
}

func isGoErrNilComparison(x *ast.BinaryExpr) bool {
	if x == nil || (x.Op != token.NEQ && x.Op != token.EQL) {
		return false
	}
	isErr := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err"))
	}
	isNil := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	return (isErr(x.X) && isNil(x.Y)) || (isNil(x.X) && isErr(x.Y))
}

func isGoLoggingCall(c *ast.CallExpr) bool {
	if c == nil {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "log", "slog", "zap", "zerolog":
		return true
	case "fmt":
		return strings.HasPrefix(sel.Sel.Name, "Print") || strings.HasPrefix(sel.Sel.Name, "Fprint")
	}
	return false
}

// dirHasGoTestFiles reports whether dir contains at least one `*_test.go` file.
func dirHasGoTestFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), "_test.go") {
			return true
		}
	}
	return false
}

// collectPythonCoveredLines opportunistically runs `pytest --cov` (when pytest-cov is installed)
// and returns a map of `"rel/path.py:line"` -> true for executed lines. Returns nil gracefully
// if pytest-cov is unavailable so mutation testing falls back to normal execution with 0 failures!
func collectPythonCoveredLines(ctx context.Context, runDir string, testCmd, extraEnv []string, relFile string, timeout time.Duration) map[string]bool {
	if len(testCmd) == 0 || !strings.HasSuffix(strings.ToLower(relFile), ".py") {
		return nil
	}
	covFile := filepath.Join(runDir, ".loup-pycov.json")
	defer os.Remove(covFile)

	modTarget := strings.TrimSuffix(filepath.ToSlash(relFile), ".py")
	modTarget = strings.ReplaceAll(modTarget, "/", ".")
	if modTarget == "" {
		return nil
	}
	args := make([]string, 0, len(testCmd)+3)
	args = append(args, testCmd[1:]...)
	args = append(args, "--cov="+modTarget, "--cov-report=json:"+covFile)

	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, testCmd[0], args...)
	cmd.Dir = runDir
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if _, err := cmd.CombinedOutput(); err != nil {
		return nil
	}
	raw, err := os.ReadFile(covFile)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var doc struct {
		Files map[string]struct {
			ExecutedLines []int `json:"executed_lines"`
		} `json:"files"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Files) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for fp, info := range doc.Files {
		norm := strings.TrimPrefix(filepath.ToSlash(fp), "./")
		for _, ln := range info.ExecutedLines {
			out[fmt.Sprintf("%s:%d", norm, ln)] = true
			out[fmt.Sprintf("%s:%d", path.Base(norm), ln)] = true
		}
	}
	return out
}

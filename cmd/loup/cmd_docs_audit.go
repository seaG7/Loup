package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var qualifiedSymBacktickRe = model.NewLazyRegexp("`[A-Za-z_][A-Za-z0-9_]*\\.[A-Z][A-Za-z0-9_]{3,}(?:\\(\\))?`")

// cmdDocsAudit implements `loup doctor --context [--strict] [--migrate [--apply] [--drop-redundant] [--force]] [--format text|json]`.
// Strictly guarantees 0 bytes written in non-migrate audit mode (never creates or updates `.git/loup/`!),
// and skips AST indexing completely when no root prompt files reference qualified `pkg.Symbol` identifiers.
func cmdDocsAudit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("doctor --context", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text | json")
	strict := fs.Bool("strict", false, "Exit 1 if any context bloat, redundancy, or staleness issue is found")
	migrate := fs.Bool("migrate", false, "Preview migrating oversized AGENTS.md/CLAUDE.md domain sections into docs/kb/<domain>.md")
	apply := fs.Bool("apply", false, "Write migrated docs/kb/<domain>.md files (requires --migrate)")
	dropRedundant := fs.Bool("drop-redundant", false, "Also delete linter-duplicate prose sections during --migrate --apply")
	force := fs.Bool("force", false, "Allow overwriting existing docs/kb/<domain>.md files during --migrate --apply")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor --context: %v\n", err)
		return model.ExitRuntimeError
	}
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor --context: %v\n", err)
		return model.ExitRuntimeError
	}
	var repo *gitrepo.Repo
	if r, _, gErr := gitrepo.OpenFast(ctx, root); gErr == nil && r != nil {
		repo = r
		root = r.TopLevel
	}
	activeRules, _ := rules.LoadDir(root)
	if *migrate {
		mRes, mErr := docs.MigrateContextFiles(root, activeRules, docs.MigrateOptions{
			Apply:         *apply,
			DropRedundant: *dropRedundant,
			Force:         *force,
		})
		if mErr != nil {
			fmt.Fprintf(os.Stderr, "loup doctor --context --migrate: %v\n", mErr)
			return model.ExitRuntimeError
		}
		if *format == "json" {
			if err := writeJSON(mRes); err != nil {
				return model.ExitRuntimeError
			}
		} else {
			fmt.Print(mRes.FormatText())
		}
		return model.ExitOK
	}

	// Zero-write read-only path: read exported symbols directly from warm facts.cbor.zst (<50ms, 0 parses!)
	// so `loup doctor --context` never stalls for 50s running an uncached full-repo parse on 100k-file repos.
	var g *graph.Graph
	hasQualifiedSyms := rootContextFilesContainQualifiedSymbols(root)
	if repo != nil && hasQualifiedSyms {
		g = loadAuditSymbolGraphFast(repo, astcore.NewParserWithRepo(repo.TopLevel))
	}
	rep := docs.AuditContextFiles(root, g, activeRules)
	if hasQualifiedSyms && g == nil {
		rep.ColdASTNote = "facts.cbor.zst cache is cold — skipped live AST stale-symbol resolution for qualified symbols (run `loup check` or `loup ctx` once to warm cache)."
	}
	if *format == "json" {
		if err := writeJSON(rep); err != nil {
			return model.ExitRuntimeError
		}
	} else {
		fmt.Print(rep.FormatText())
	}
	if *strict && !rep.Passed {
		return model.ExitBlocker
	}
	return model.ExitOK
}

func rootContextFilesContainQualifiedSymbols(repoRoot string) bool {
	candidates := []string{"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".clinerules", ".windsurfrules", ".github/copilot-instructions.md"}
	for _, sub := range []struct{ dir, ext string }{
		{".claude/rules", ".md"},
		{".agents/rules", ".md"},
		{".cursor/rules", ".mdc"},
		{".clinerules", ".md"},
		{".windsurf/rules", ".md"},
	} {
		if entries, err := os.ReadDir(filepath.Join(repoRoot, filepath.FromSlash(sub.dir))); err == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), sub.ext) {
					candidates = append(candidates, sub.dir+"/"+e.Name())
				}
			}
		}
	}
	for _, rel := range candidates {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if info, sErr := os.Stat(full); sErr != nil || info.IsDir() {
			continue
		}
		raw, err := os.ReadFile(full)
		if err == nil && qualifiedSymBacktickRe.Match(raw) {
			return true
		}
	}
	return false
}

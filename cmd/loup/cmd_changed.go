package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func cmdChanged(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("changed", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree (default true when --tests is off)")
	testsFlag := fs.Bool("tests", false, "Select minimal graph-impacted affected test files and runnable test commands")
	shardsFlag := fs.Int("shards", 4, "Number of test shards for --format github-matrix (1..16)")
	format := fs.String("format", "text", "Output format: text | json | github-outputs | github-matrix")
	args = reorderFlags(args, map[string]bool{"base": true, "shards": true, "format": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json", "github-outputs", "github-matrix"); err != nil {
		fmt.Fprintf(os.Stderr, "loup test changed: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup test changed: %v\n", err)
		return model.ExitRuntimeError
	}
	var changes []gitrepo.FileChange
	var code int
	if fs.NArg() > 0 {
		changes, _, _, _, code = resolveExplicitRange(ctx, repo, fs.Arg(0))
	} else {
		useCI := *ciFlag || !*testsFlag
		changes, _, _, _, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, useCI)
	}
	if code != -1 {
		if *format == "github-outputs" && !*testsFlag {
			fmt.Println("workflows=true\nsql=true\nopenapi=true\ncode=true")
			return model.ExitOK
		}
		return code
	}

	if *testsFlag {
		changedPaths := make([]string, 0, len(changes))
		changedSet := make(map[string]bool, len(changes))
		for _, ch := range changes {
			changedPaths = append(changedPaths, ch.Path)
			changedSet[filepath.ToSlash(ch.Path)] = true
		}
		testFiles := selectPairedTestTargets(ctx, repo, changes, changedPaths, changedSet, true)
		testSpecs := graph.InferTestCommandSpecsWithDirect(repo.TopLevel, testFiles, changedSet)
		testCmds := make([]string, len(testSpecs))
		for i, sp := range testSpecs {
			testCmds[i] = sp.ShellString()
		}

		switch *format {
		case "json":
			out := struct {
				ChangedFiles  []string `json:"changed_files"`
				AffectedTests []string `json:"affected_tests"`
				Commands      []string `json:"commands"`
			}{ChangedFiles: changedPaths, AffectedTests: testFiles, Commands: testCmds}
			if err := writeJSON(out); err != nil {
				fmt.Fprintf(os.Stderr, "loup test changed --tests: %v\n", err)
				return model.ExitRuntimeError
			}
		case "github-matrix":
			type matrixShard struct {
				Shard     int    `json:"shard"`
				Ecosystem string `json:"ecosystem"`
				Dir       string `json:"dir"`
				Runner    string `json:"runner"`
				Packages  string `json:"packages"`
			}
			type matrixOut struct {
				HasTests bool          `json:"has_tests"`
				Include  []matrixShard `json:"include"`
			}
			out := matrixOut{Include: []matrixShard{}}
			if len(testSpecs) > 0 {
				numShards := min(max(*shardsFlag, 1), 16)
				type ecoGroupKey struct {
					ecosystem string
					dir       string
					runner    string
				}
				grouped := make(map[ecoGroupKey][]string)
				var groupOrder []ecoGroupKey
				for _, sp := range testSpecs {
					eco, runner, targets := decomposeTestSpecForMatrix(sp)
					if len(targets) == 0 {
						continue
					}
					k := ecoGroupKey{ecosystem: eco, dir: sp.Dir, runner: runner}
					if _, exists := grouped[k]; !exists {
						groupOrder = append(groupOrder, k)
					}
					grouped[k] = append(grouped[k], targets...)
				}
				shardIdx := 0
				for _, k := range groupOrder {
					targets := grouped[k]
					slices.Sort(targets)
					targets = slices.Compact(targets)
					if len(targets) == 0 {
						continue
					}
					out.HasTests = true
					actualShards := min(numShards, len(targets))
					buckets := make([][]string, actualShards)
					for i, tgt := range targets {
						buckets[i%actualShards] = append(buckets[i%actualShards], tgt)
					}
					for _, b := range buckets {
						shardIdx++
						quoted := make([]string, len(b))
						for j, item := range b {
							if strings.ContainsAny(item, " \t") {
								quoted[j] = `"` + strings.ReplaceAll(item, `"`, `\"`) + `"`
							} else {
								quoted[j] = item
							}
						}
						out.Include = append(out.Include, matrixShard{
							Shard:     shardIdx,
							Ecosystem: k.ecosystem,
							Dir:       k.dir,
							Runner:    k.runner,
							Packages:  strings.Join(quoted, " "),
						})
					}
				}
			}
			if err := writeJSON(out); err != nil {
				fmt.Fprintf(os.Stderr, "loup test changed --tests --format github-matrix: %v\n", err)
				return model.ExitRuntimeError
			}
		case "github-outputs":
			var workflows, sqlFiles, openapi, codeChanged bool
			for _, ch := range changes {
				l := strings.ToLower(ch.Path)
				switch {
				case strings.HasPrefix(l, ".github/workflows/"):
					workflows = true
				case strings.HasSuffix(l, ".sql") || strings.Contains(l, "migration"):
					sqlFiles = true
				case strings.Contains(l, "openapi") || strings.Contains(l, "swagger"):
					openapi = true
				default:
					if !strings.HasSuffix(l, ".md") && !strings.HasSuffix(l, ".txt") {
						codeChanged = true
					}
				}
			}
			quotedTests := make([]string, len(testFiles))
			for i, tf := range testFiles {
				if strings.ContainsAny(tf, " \t") {
					quotedTests[i] = `"` + strings.ReplaceAll(tf, `"`, `\"`) + `"`
				} else {
					quotedTests[i] = tf
				}
			}
			safeTests := sanitizeGitHubOutputValue(strings.Join(quotedTests, " "))
			safeCmds := sanitizeGitHubOutputValue(strings.Join(testCmds, " ; "))
			fmt.Printf("workflows=%t\nsql=%t\nopenapi=%t\ncode=%t\naffected_tests=%s\ntest_commands=%s\n",
				workflows, sqlFiles, openapi, codeChanged, safeTests, safeCmds)
		default:
			if len(testFiles) == 0 {
				fmt.Println("loup test changed --tests: 0 affected test files")
				return model.ExitOK
			}
			fmt.Printf("=== LOUP AFFECTED TESTS (%d file(s)) ===\n", len(testFiles))
			for _, tf := range testFiles {
				fmt.Printf("  - %s\n", tf)
			}
			if len(testCmds) > 0 {
				fmt.Println("\n[Run Commands]")
				for _, c := range testCmds {
					fmt.Printf("  %s\n", c)
				}
			}
		}
		return model.ExitOK
	}

	var workflows, sqlFiles, openapi, codeChanged bool
	for _, ch := range changes {
		l := strings.ToLower(ch.Path)
		switch {
		case strings.HasPrefix(l, ".github/workflows/"):
			workflows = true
		case strings.HasSuffix(l, ".sql"):
			sqlFiles = true
		case strings.Contains(l, "openapi"):
			openapi = true
		case strings.HasSuffix(l, ".md") || filepath.Base(l) == ".gitignore" || filepath.Base(l) == ".gitattributes":
		default:
			codeChanged = true
		}
	}
	if *format == "github-outputs" {
		fmt.Printf("workflows=%v\nsql=%v\nopenapi=%v\ncode=%v\n", workflows, sqlFiles, openapi, codeChanged)
		return model.ExitOK
	}
	if *format == "json" {
		if err := writeJSON(changes); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	for _, ch := range changes {
		fmt.Printf("%s\t%s\n", ch.Kind, ch.Path)
	}
	return model.ExitOK
}

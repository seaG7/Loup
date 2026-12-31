package rules

import (
	"bytes"
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

type compiledRuleSet struct {
	primaries   []*CompiledPattern
	allExtra    []*CompiledPattern
	anyExtra    []*CompiledPattern
	notPat      *CompiledPattern
	insidePat   *CompiledPattern
	hasPat      *CompiledPattern
	followsPat  *CompiledPattern
	precedesPat *CompiledPattern
	constraints map[string]*regexp.Regexp
}

func compileRuleSet(r model.RuleSpec, langName string) (*compiledRuleSet, error) {
	rs := &compiledRuleSet{}
	cleanup := func() { rs.Close() }

	compileOne := func(p string) (*CompiledPattern, error) {
		if strings.TrimSpace(p) == "" {
			return nil, nil
		}
		return CompileStructuralPattern(langName, p)
	}

	if r.Pattern != "" {
		cp, err := compileOne(r.Pattern)
		if err != nil {
			cleanup()
			return nil, err
		}
		rs.primaries = append(rs.primaries, cp)
	} else if len(r.All) > 0 {
		cp, err := compileOne(r.All[0])
		if err != nil {
			cleanup()
			return nil, err
		}
		rs.primaries = append(rs.primaries, cp)
	} else if len(r.Any) > 0 {
		for _, ap := range r.Any {
			cp, err := compileOne(ap)
			if err != nil {
				cleanup()
				return nil, err
			}
			rs.primaries = append(rs.primaries, cp)
		}
	} else {
		return nil, fmt.Errorf("ast_pattern rule %q requires pattern, all, or any", r.ID)
	}

	if len(r.All) > 0 && (r.Pattern != "" || len(r.All) > 1) {
		startIdx := 1
		if r.Pattern != "" {
			startIdx = 0
		}
		for _, p := range r.All[startIdx:] {
			cp, err := compileOne(p)
			if err != nil {
				cleanup()
				return nil, err
			}
			rs.allExtra = append(rs.allExtra, cp)
		}
	}
	if len(r.Any) > 0 && (r.Pattern != "" || len(r.All) > 0) {
		for _, ap := range r.Any {
			cp, err := compileOne(ap)
			if err != nil {
				cleanup()
				return nil, err
			}
			rs.anyExtra = append(rs.anyExtra, cp)
		}
	}

	var err error
	if rs.notPat, err = compileOne(r.Not); err != nil {
		cleanup()
		return nil, err
	}
	if rs.insidePat, err = compileOne(r.Inside); err != nil {
		cleanup()
		return nil, err
	}
	if rs.hasPat, err = compileOne(r.Has); err != nil {
		cleanup()
		return nil, err
	}
	if rs.followsPat, err = compileOne(r.Follows); err != nil {
		cleanup()
		return nil, err
	}
	if rs.precedesPat, err = compileOne(r.Precedes); err != nil {
		cleanup()
		return nil, err
	}
	if len(r.Constraints) > 0 {
		rs.constraints = make(map[string]*regexp.Regexp, len(r.Constraints))
		for k, expr := range r.Constraints {
			re, rErr := regexp.Compile(expr)
			if rErr != nil {
				cleanup()
				return nil, fmt.Errorf("invalid constraint regex for %s: %w", k, rErr)
			}
			if !strings.HasPrefix(k, "$") {
				k = "$" + k
			}
			rs.constraints[k] = re
		}
	}
	return rs, nil
}

func (rs *compiledRuleSet) Close() {
	if rs == nil {
		return
	}
	for _, cp := range rs.primaries {
		cp.Close()
	}
	for _, cp := range rs.allExtra {
		cp.Close()
	}
	for _, cp := range rs.anyExtra {
		cp.Close()
	}
	rs.notPat.Close()
	rs.insidePat.Close()
	rs.hasPat.Close()
	rs.followsPat.Close()
	rs.precedesPat.Close()
}

func (rs *compiledRuleSet) matchTree(root *gts.Node, tsLang *gts.Language, src []byte) []StructMatch {
	var matches []StructMatch
	seenSpan := make(map[[2]uint32]bool)

	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			return gts.WalkSkipChildren
		}
		for _, cp := range rs.primaries {
			binds := make(map[string]string)
			budget := 4096
			if !matchCSTNode(cp, cp.Root, node, tsLang, src, binds, &budget) {
				continue
			}
			okAll := true
			for _, extra := range rs.allExtra {
				b2 := 4096
				if !matchCSTNode(extra, extra.Root, node, tsLang, src, binds, &b2) {
					okAll = false
					break
				}
			}
			if !okAll {
				continue
			}
			anyBranches := rs.anyExtra
			if len(anyBranches) == 0 {
				anyBranches = []*CompiledPattern{nil}
			}
			matchedBranch := false
			var matchedBinds map[string]string
			for _, extra := range anyBranches {
				trial := cloneStringMap(binds)
				if extra != nil {
					b2 := 4096
					if !matchCSTNode(extra, extra.Root, node, tsLang, src, trial, &b2) {
						continue
					}
				}
				// Thread `trial` through every positive relational predicate FIRST (`inside`/`has`/`follows`/`precedes`)
				// so newly bound `$VAR`s are visible to `not:` and `constraints`, then evaluate `not:` on the candidate node!
				if rs.insidePat != nil && !ancestorMatchesPatternWithBinds(rs.insidePat, node, tsLang, src, trial) {
					continue
				}
				if rs.hasPat != nil && !subtreeMatchesPatternWithBinds(rs.hasPat, node, tsLang, src, trial, true) {
					continue
				}
				if rs.followsPat != nil && !siblingMatchesPatternWithBinds(rs.followsPat, node, tsLang, src, trial, true) {
					continue
				}
				if rs.precedesPat != nil && !siblingMatchesPatternWithBinds(rs.precedesPat, node, tsLang, src, trial, false) {
					continue
				}
				if rs.notPat != nil {
					nb := 2048
					notTrial := cloneStringMap(trial)
					if matchCSTNode(rs.notPat, rs.notPat.Root, node, tsLang, src, notTrial, &nb) {
						continue
					}
				}
				if !constraintsSatisfied(rs.constraints, trial) {
					continue
				}
				matchedBranch = true
				matchedBinds = trial
				break
			}
			if !matchedBranch {
				continue
			}

			span := [2]uint32{node.StartByte(), node.EndByte()}
			if seenSpan[span] {
				continue
			}
			seenSpan[span] = true
			matches = append(matches, StructMatch{
				StartByte: int(node.StartByte()),
				EndByte:   int(node.EndByte()),
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
				Bindings:  matchedBinds,
			})
			break
		}
		return gts.WalkContinue
	})

	slices.SortFunc(matches, func(a, b StructMatch) int {
		return cmp.Compare(a.StartByte, b.StartByte)
	})
	return matches
}

func constraintsSatisfied(constraints map[string]*regexp.Regexp, binds map[string]string) bool {
	for k, re := range constraints {
		val, ok := binds[k]
		if !ok || !re.MatchString(val) {
			return false
		}
	}
	return true
}

func subtreeMatchesPatternWithBinds(cp *CompiledPattern, root *gts.Node, lang *gts.Language, src []byte, outerBinds map[string]string, mergeBinds bool) bool {
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if found {
			return gts.WalkStop
		}
		b := 2048
		trial := cloneStringMap(outerBinds)
		if matchCSTNode(cp, cp.Root, n, lang, src, trial, &b) {
			if mergeBinds {
				for k, v := range trial {
					outerBinds[k] = v
				}
			}
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func ancestorMatchesPatternWithBinds(cp *CompiledPattern, node *gts.Node, lang *gts.Language, src []byte, outerBinds map[string]string) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		b := 2048
		trial := cloneStringMap(outerBinds)
		if matchCSTNode(cp, cp.Root, cur, lang, src, trial, &b) {
			for k, v := range trial {
				outerBinds[k] = v
			}
			return true
		}
	}
	return false
}

func siblingMatchesPatternWithBinds(cp *CompiledPattern, node *gts.Node, lang *gts.Language, src []byte, outerBinds map[string]string, preceding bool) bool {
	cur := node
	if p := cur.Parent(); p != nil && p.Type(lang) == "expression_statement" {
		cur = p
	}
	parent := cur.Parent()
	if parent == nil {
		return false
	}
	myIdx := -1
	for i := range parent.NamedChildCount() {
		if parent.NamedChild(i) == cur {
			myIdx = i
			break
		}
	}
	if myIdx < 0 {
		return false
	}
	if preceding {
		for i := myIdx - 1; i >= 0; i-- {
			if subtreeMatchesPatternWithBinds(cp, parent.NamedChild(i), lang, src, outerBinds, true) {
				return true
			}
		}
	} else {
		for i := myIdx + 1; i < parent.NamedChildCount(); i++ {
			if subtreeMatchesPatternWithBinds(cp, parent.NamedChild(i), lang, src, outerBinds, true) {
				return true
			}
		}
	}
	return false
}

// ExpandFixTemplate substitutes captured `$VAR` / `$$$ARGS` meta-variables into a rule's `fix` template.
func ExpandFixTemplate(tmpl string, binds map[string]string) string {
	if tmpl == "" {
		return ""
	}
	return metaVarRe.ReplaceAllStringFunc(tmpl, func(tok string) string {
		if val, ok := binds[tok]; ok {
			return val
		}
		return tok
	})
}

// EvaluateStructuralRules executes `kind = "ast_pattern"` rules against changed source files,
// pre-compiling each rule ONCE, reusing shared pooled CSTs when available, filtering to diff-added
// lines ONLY when `ctx.AddedLinesByPath != nil` (and `r.ScopeMode != "file"`), and populating `Finding.Fix`.
func EvaluateStructuralRules(specs []model.RuleSpec, ctx EvalContext) []model.Finding {
	if len(ctx.RawByPath) == 0 {
		return nil
	}
	var findings []model.Finding
	for _, r := range specs {
		if r.Kind != model.RuleASTPattern {
			continue
		}
		findings = append(findings, evalOneStructuralRule(r, ctx)...)
	}
	return findings
}

func evalOneStructuralRule(r model.RuleSpec, ctx EvalContext) []model.Finding {
	var findings []model.Finding
	// Pre-compile patterns ONCE per rule when r.Lang is explicit; close promptly when this rule finishes!
	var sharedRS *compiledRuleSet
	if r.Lang != "" {
		rs, err := compileRuleSet(r, r.Lang)
		if err != nil {
			return nil
		}
		sharedRS = rs
		defer sharedRS.Close()
	}
	// Cache compiledRuleSet per language so rules with omitted `lang` compile ONCE per language!
	rsByLang := make(map[string]*compiledRuleSet)
	failedLang := make(map[string]bool)
	defer func() {
		for _, rs := range rsByLang {
			rs.Close()
		}
	}()
	for _, rawF := range ctx.ChangedFiles {
		f := filepath.ToSlash(rawF)
		if r.ExcludeTests && (astcore.IsTestFile(f) || astcore.IsTestHelperFile(f)) {
			continue
		}
		if len(r.Scope) > 0 && !MatchAnyGlob(r.Scope, f) {
			continue
		}
		src := ctx.RawByPath[f]
		if len(src) == 0 {
			continue
		}
		_, tsLang := resolveStructLangForFile(f, r.Lang)
		if tsLang == nil {
			continue
		}

		rs := sharedRS
		if rs == nil {
			langName := inferLangNameFromExt(f)
			if langName == "" || failedLang[langName] {
				continue
			}
			if cached, ok := rsByLang[langName]; ok {
				rs = cached
			} else {
				compiled, err := compileRuleSet(r, langName)
				if err != nil {
					failedLang[langName] = true
					continue
				}
				rsByLang[langName] = compiled
				rs = compiled
			}
		}

		// Reuse pre-parsed pooled CST from verify.Run (always LF-normalized!) or parse LF-normalized bytes.
		// For `.vue`/`.svelte`, ALWAYS route through `astcore.ParseCST` (script-block extraction with 1:1 byte offsets)
		// and never fall back to parsing raw HTML `<template>` with a JS/TS parser!
		ext := strings.ToLower(filepath.Ext(f))
		isSFC := ext == ".vue" || ext == ".svelte"
		var root *gts.Node
		var candLang *gts.Language
		var ownedCST *astcore.ParsedCST
		var ownedTree *gts.Tree
		var matchSrc []byte
		if cst := ctx.CSTByPath[f]; cst != nil && cst.Tree != nil && cst.Tree.RootNode() != nil && (isSFC || cst.Lang == tsLang) {
			root = cst.Tree.RootNode()
			candLang = cst.Lang
			matchSrc = cst.Src
		} else {
			normSrc := src
			if bytes.Contains(normSrc, []byte("\r\n")) {
				normSrc = bytes.ReplaceAll(normSrc, []byte("\r\n"), []byte("\n"))
			}
			matchSrc = normSrc
			if pooled := astcore.ParseCST(f, normSrc); pooled != nil && pooled.Tree != nil && pooled.Tree.RootNode() != nil && (isSFC || pooled.Lang == tsLang) {
				ownedCST = pooled
				root = pooled.Tree.RootNode()
				candLang = pooled.Lang
				matchSrc = pooled.Src
			} else {
				if pooled != nil {
					pooled.Release()
				}
				if !isSFC {
					p := gts.NewParser(tsLang)
					tree, pErr := p.Parse(normSrc)
					if pErr == nil && tree != nil && tree.RootNode() != nil {
						ownedTree = tree
						root = tree.RootNode()
						candLang = tsLang
					} else if tree != nil {
						tree.Release()
					}
				}
			}
		}

		var matches []StructMatch
		if root != nil && candLang != nil {
			matches = rs.matchTree(root, candLang, matchSrc)
		}
		if ownedCST != nil {
			ownedCST.Release()
		}
		if ownedTree != nil {
			ownedTree.Release()
		}

		// Diff-line filter ONLY when ctx.AddedLinesByPath != nil and rule is not whole-file (`scope_mode = "file"`).
		var addedLines map[int]bool
		filterToDiff := ctx.AddedLinesByPath != nil && !strings.EqualFold(strings.TrimSpace(r.ScopeMode), "file")
		if filterToDiff {
			addedLines = ctx.AddedLinesByPath[f]
		}
		for _, m := range matches {
			if filterToDiff && !matchOverlapsLines(m.StartLine, m.EndLine, addedLines) {
				continue
			}
			ev := ""
			if m.StartByte >= 0 && m.EndByte <= len(matchSrc) && m.StartByte < m.EndByte {
				ev = firstLineRuneTrunc(string(matchSrc[m.StartByte:m.EndByte]), 100)
			}
			finding := model.Finding{
				RuleID:         "CUSTOM:" + r.ID,
				Category:       "custom-rule",
				Severity:       r.Severity,
				NoInlineWaiver: r.Severity == model.SevBlocker,
				File:           f,
				Line:           m.StartLine,
				EndLine:        m.EndLine,
				Message:        cmp.Or(r.Message, r.Description, fmt.Sprintf("Matched structural rule %s", r.ID)),
				Evidence:       ev,
			}
			if r.Fix != "" && m.StartByte >= 0 && m.EndByte <= len(matchSrc) && m.StartByte <= m.EndByte {
				finding.Fix = &model.TextEdit{
					File:        f,
					StartByte:   m.StartByte,
					EndByte:     m.EndByte,
					Replacement: ExpandFixTemplate(r.Fix, m.Bindings),
					RuleID:      "CUSTOM:" + r.ID,
				}
			}
			findings = append(findings, finding)
		}
	}
	return findings
}

func matchOverlapsLines(startLn, endLn int, lines map[int]bool) bool {
	if len(lines) == 0 {
		return false
	}
	if endLn < startLn {
		endLn = startLn
	}
	for ln := startLn; ln <= endLn; ln++ {
		if lines[ln] {
			return true
		}
	}
	return false
}

func firstLineRuneTrunc(s string, maxRunes int) string {
	line, _, _ := strings.Cut(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")), "\n")
	line = strings.TrimSpace(line)
	r := []rune(line)
	if len(r) <= maxRunes {
		return line
	}
	return string(r[:max(1, maxRunes-3)]) + "..."
}

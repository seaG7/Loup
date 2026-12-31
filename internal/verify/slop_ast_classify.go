package verify

import (
	"bytes"
	"strings"
	"unicode"

	gts "github.com/odvcencio/gotreesitter"
)

// cstBlockIsEmpty returns true when a catch/block has zero executable statements (ignoring comments and `;`).
func cstBlockIsEmpty(block *gts.Node, lang *gts.Language) bool {
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" || ck == "empty_statement" {
			continue
		}
		return false
	}
	return true
}

// hasSubstantiveCatchRationale returns true ONLY when a catch/except block contains a real
// explanatory comment (>= 2 unique meaningful non-boilerplate words), rejecting trivial AI bypasses
// like `// ignore`, `// just ignore this for now`, or `// nothing to do here`.
func hasSubstantiveCatchRationale(block *gts.Node, lang *gts.Language, src []byte) bool {
	if block == nil {
		return false
	}
	seen := make(map[string]bool)
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck != "comment" && ck != "line_comment" && ck != "block_comment" {
			continue
		}
		if collectRationaleWords(ch.Text(src), seen) {
			return true
		}
	}
	return false
}

func hasSubstantiveCatchRationaleWithHeader(clause, body *gts.Node, lang *gts.Language, src []byte) bool {
	if hasSubstantiveCatchRationale(body, lang, src) {
		return true
	}
	if clause == nil {
		return false
	}
	seen := make(map[string]bool)
	for i := range clause.NamedChildCount() {
		ch := clause.NamedChild(i)
		if ch == body {
			continue
		}
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			if collectRationaleWords(ch.Text(src), seen) {
				return true
			}
		}
	}
	if sb := int(clause.StartByte()); sb < len(src) {
		rest := src[sb:]
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
		}
		if hash := bytes.IndexByte(rest, '#'); hash >= 0 {
			if collectRationaleWords(string(rest[hash:]), seen) {
				return true
			}
		}
	}
	return false
}

func collectRationaleWords(raw string, seen map[string]bool) bool {
	txt := strings.TrimSpace(raw)
	txt = strings.TrimPrefix(txt, "//")
	txt = strings.TrimPrefix(txt, "#")
	txt = strings.TrimPrefix(txt, "/*")
	txt = strings.TrimSuffix(txt, "*/")
	for tok := range strings.FieldsSeq(strings.ToLower(txt)) {
		w := strings.Trim(tok, ".,:;!?()[]{}\"'`-*_/")
		if len(w) < 3 || !containsLetterRune(w) {
			continue
		}
		switch w {
		case "ignore", "ignored", "ignoring", "noop", "pass", "todo", "fixme",
			"silence", "silenced", "silent", "silently", "swallow", "swallowed",
			"empty", "skip", "skipped", "suppress", "suppressed", "discard", "discarded",
			"error", "errors", "err", "exception", "exceptions", "catch", "caught",
			"fail", "failed", "failure", "failures", "intentionally", "intentional",
			"just", "this", "that", "these", "those", "for", "now", "not", "the", "and", "but",
			"with", "from", "into", "here", "there", "nothing", "safe", "safely", "fine", "okay",
			"needed", "matter", "matters", "expected", "handled", "dont", "care",
			"never", "mind", "whatever", "temporary", "temp", "will", "fix", "later":
			continue
		}
		seen[w] = true
		if len(seen) >= 2 {
			return true
		}
	}
	return false
}

func isInsideFinallyBlock(node *gts.Node, lang *gts.Language) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.Type(lang) {
		case "finally_clause", "finally_block", "ensure":
			return true
		case "arrow_function", "function_declaration", "function_expression", "function_definition",
			"method_definition", "method_declaration", "lambda", "closure_expression", "anonymous_method_expression":
			return false
		}
	}
	return false
}

// tryBodyIsBestEffortCleanup returns true when the sibling `try` body consists of 1..3 simple
// cleanup/probe/parse/cache/telemetry/optional-import statements (never mixing in critical write sinks!).
func tryBodyIsBestEffortCleanup(catchNode *gts.Node, lang *gts.Language, src []byte) bool {
	tryStmt := catchNode.Parent()
	if tryStmt == nil {
		return false
	}
	body := tryStmt.ChildByFieldName("body", lang)
	if body == nil {
		for i := range tryStmt.NamedChildCount() {
			ch := tryStmt.NamedChild(i)
			ck := ch.Type(lang)
			if ck == "statement_block" || ck == "block" || ck == "compound_statement" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	var stmts []*gts.Node
	for i := range body.NamedChildCount() {
		ch := body.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		stmts = append(stmts, ch)
		if len(stmts) > 3 {
			return false
		}
	}
	if len(stmts) == 0 {
		return false
	}
	hasCleanupOrOptional := false
	for _, stmt := range stmts {
		sk := stmt.Type(lang)
		if sk == "import_statement" || sk == "import_from_statement" {
			hasCleanupOrOptional = true
			continue
		}
		if sk == "if_statement" && stmt.ChildByFieldName("alternative", lang) == nil {
			if cons := stmt.ChildByFieldName("consequence", lang); cons != nil {
				if cons.Type(lang) == "statement_block" || cons.Type(lang) == "block" {
					var inner *gts.Node
					cnt := 0
					for i := range cons.NamedChildCount() {
						ch := cons.NamedChild(i)
						ck := ch.Type(lang)
						if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
							continue
						}
						cnt++
						if cnt > 1 {
							return false
						}
						inner = ch
					}
					if inner != nil {
						stmt = inner
					}
				} else {
					stmt = cons
				}
			}
		}
		call := unwrapSingleCallNode(stmt, lang)
		if call == nil {
			call = unwrapAssignedCallNode(stmt, lang)
		}
		if call == nil {
			if (stmt.Type(lang) == "assignment" || stmt.Type(lang) == "expression_statement") && !cstContainsAnyCall(stmt, lang) {
				continue
			}
			return false
		}
		if isBestEffortCleanupCallee(call, lang, src) {
			hasCleanupOrOptional = true
			continue
		}
		return false
	}
	return hasCleanupOrOptional
}

func cstContainsAnyCall(root *gts.Node, lang *gts.Language) bool {
	if root == nil {
		return false
	}
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(lang) {
		case "call_expression", "call", "invocation_expression", "method_invocation", "new_expression":
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func unwrapAssignedCallNode(stmt *gts.Node, lang *gts.Language) *gts.Node {
	if stmt == nil {
		return nil
	}
	switch stmt.Type(lang) {
	case "lexical_declaration", "variable_declaration":
		if stmt.NamedChildCount() == 1 {
			decl := stmt.NamedChild(0)
			if val := decl.ChildByFieldName("value", lang); val != nil {
				return unwrapSingleCallNode(val, lang)
			}
		}
	case "expression_statement":
		if stmt.NamedChildCount() == 1 && stmt.NamedChild(0).Type(lang) == "assignment" {
			if rhs := stmt.NamedChild(0).ChildByFieldName("right", lang); rhs != nil {
				return unwrapSingleCallNode(rhs, lang)
			}
		}
	case "assignment":
		if rhs := stmt.ChildByFieldName("right", lang); rhs != nil {
			return unwrapSingleCallNode(rhs, lang)
		}
	}
	return nil
}

func unwrapSingleCallNode(n *gts.Node, lang *gts.Language) *gts.Node {
	cur := n
	for range 4 {
		if cur == nil {
			return nil
		}
		switch cur.Type(lang) {
		case "call_expression", "call", "invocation_expression", "method_invocation":
			return cur
		case "expression_statement", "await_expression", "await", "return_statement", "parenthesized_expression":
			if cur.NamedChildCount() != 1 {
				return nil
			}
			cur = cur.NamedChild(0)
		default:
			return nil
		}
	}
	return nil
}

func isPromiseReceiverBestEffortCleanup(catchFnNode *gts.Node, lang *gts.Language, src []byte) bool {
	if catchFnNode == nil || catchFnNode.Type(lang) != "member_expression" {
		return false
	}
	obj := catchFnNode.ChildByFieldName("object", lang)
	if obj == nil {
		return false
	}
	call := unwrapSingleCallNode(obj, lang)
	if call == nil {
		return false
	}
	return isBestEffortCleanupCallee(call, lang, src)
}

func isBestEffortCleanupCallee(call *gts.Node, lang *gts.Language, src []byte) bool {
	fn := call.ChildByFieldName("function", lang)
	if fn == nil {
		fn = call.ChildByFieldName("name", lang)
	}
	if fn == nil && call.NamedChildCount() > 0 {
		fn = call.NamedChild(0)
	}
	if fn == nil {
		return false
	}
	fnTxt := strings.TrimSpace(fn.Text(src))
	if fnTxt == "" || len(fnTxt) > 80 || strings.ContainsAny(fnTxt, "(\n,;") {
		return false
	}
	low := strings.ToLower(fnTxt)
	if low == "os.remove" || low == "os.unlink" || low == "os.makedirs" || low == "shutil.rmtree" ||
		low == "fs.unlinksync" || low == "fs.rmsync" || low == "fs.statsync" ||
		low == "json.parse" || low == "json.loads" || low == "url" || low == "new url" ||
		strings.HasPrefix(low, "localstorage.") || strings.HasPrefix(low, "sessionstorage.") ||
		strings.HasPrefix(low, "window.localstorage.") || strings.HasPrefix(low, "window.sessionstorage.") ||
		strings.HasPrefix(low, "navigator.clipboard.") || strings.HasPrefix(low, "window.navigator.clipboard.") ||
		strings.HasPrefix(low, "cache.") || strings.HasPrefix(low, "telemetry.") ||
		strings.HasPrefix(low, "analytics.") || strings.HasPrefix(low, "metrics.") ||
		strings.HasPrefix(low, "sentry.") {
		return true
	}
	leaf := low
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "unlink", "unlinksync", "rmsync", "rmtree", "rmdir", "makedirs", "stat", "statsync",
		"deletemessage", "delete_message", "answercallbackquery", "answer_callback_query",
		"cleartimeout", "clearinterval", "abort", "cancel", "kill", "terminate", "shutdown", "flush",
		"disconnect", "dispose", "focus", "blur", "scrollintoview", "close", "remove",
		"revokeobjecturl", "releasepointercapture", "play", "vibrate":
		return true
	}
	return false
}

// isCriticalWriteSinkName enforces strict Receiver+Verb conjunction (or unambiguous compound names)
// to detect persistence/state/money write operations with near-0% FP. Uses segment/word boundaries
// for exclusions so domain identifiers like `catalog.Save()`, `dialog.Create()`, `db.InsertAttempt()`,
// and `tx.UpdateTemplate()` are NEVER falsely excluded!
func isCriticalWriteSinkName(callee string) bool {
	s := strings.TrimSpace(callee)
	if s == "" || len(s) > 100 || strings.ContainsAny(s, "(\n,;") {
		return false
	}
	low := strings.ToLower(s)
	if low == "exec.command" || strings.HasPrefix(low, "exec.command") ||
		strings.Contains(low, "localstorage") || strings.Contains(low, "sessionstorage") ||
		strings.Contains(low, "responsewriter") {
		return false
	}
	// Strip leading `self.` / `this.` / `_` field prefix on receivers
	trimmed := strings.TrimPrefix(strings.TrimPrefix(low, "self."), "this.")
	// Segment/word-boundary exclusion check on receiver path (prevents `"log."` killing `catalog.Save`
	// or `"temp"` killing `db.InsertAttempt` / `tx.UpdateTemplate`!).
	if dot := strings.LastIndexByte(trimmed, '.'); dot > 0 {
		for seg := range strings.SplitSeq(trimmed[:dot], ".") {
			cleanSeg := strings.TrimLeft(seg, "_")
			if isNonCriticalSinkSegment(cleanSeg) {
				return false
			}
		}
	}

	// 1. Unambiguous compound function/method names (even without a receiver)
	leaf := trimmed
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "set_kv", "save_order", "cancel_order", "place_order", "submit_order",
		"charge_card", "refund_payment", "commit_tx", "persist_state", "write_state":
		return true
	}
	// 2. Strict Receiver + Mutating Verb conjunction
	dot := strings.LastIndexByte(trimmed, '.')
	if dot <= 0 || dot+1 >= len(trimmed) {
		return false
	}
	recv := trimmed[:dot]
	if rdot := strings.LastIndexByte(recv, '.'); rdot >= 0 && rdot+1 < len(recv) {
		recv = recv[rdot+1:]
	}
	recvClean := strings.TrimLeft(recv, "_")
	method := trimmed[dot+1:]
	recvOK := false
	switch recvClean {
	case "db", "tx", "txn", "conn", "cursor", "sql", "sqlite", "pg", "prisma", "knex",
		"sequelize", "typeorm", "drizzle", "mongoose", "mongo", "ledger", "wallet",
		"payment", "payments", "billing", "stripe", "broker", "exchange", "order_repo",
		"orders_repo", "kv", "state_store", "statestore", "dbcontext", "playerprefs":
		recvOK = true
	default:
		if strings.HasSuffix(recvClean, "_db") || strings.HasSuffix(recvClean, "_tx") ||
			strings.HasSuffix(recvClean, "_store") || strings.HasSuffix(recvClean, "_ledger") ||
			strings.HasSuffix(recvClean, "_repo") || strings.HasSuffix(recvClean, "_repository") ||
			strings.HasSuffix(recvClean, "store") || strings.HasSuffix(recvClean, "repo") ||
			strings.HasSuffix(recvClean, "repository") || strings.HasSuffix(recvClean, "dbcontext") ||
			strings.HasSuffix(recvClean, "ledger") {
			recvOK = true
		}
	}
	if !recvOK {
		return false
	}
	origMethod := s
	if odot := strings.LastIndexByte(s, '.'); odot >= 0 && odot+1 < len(s) {
		origMethod = s[odot+1:]
	}
	for _, verb := range []string{"exec", "execute", "commit", "insert", "update", "upsert", "delete", "save", "persist", "create", "put", "set_kv", "charge", "refund", "transfer"} {
		if method == verb || strings.HasPrefix(method, verb+"_") {
			return true
		}
		if len(origMethod) > len(verb) && strings.ToLower(origMethod[:len(verb)]) == verb && origMethod[len(verb)] >= 'A' && origMethod[len(verb)] <= 'Z' {
			return true
		}
	}
	return false
}

func isNonCriticalSinkSegment(seg string) bool {
	if seg == "" {
		return false
	}
	switch seg {
	case "cache", "tmp", "temp", "metrics", "telemetry", "analytics", "log", "logger",
		"hash", "buf", "buffer", "builder", "regex", "regexp":
		return true
	}
	for _, tok := range strings.Split(seg, "_") {
		switch tok {
		case "cache", "tmp", "temp", "metrics", "telemetry", "analytics", "logger", "log":
			return true
		}
	}
	return strings.HasPrefix(seg, "cache") || strings.HasSuffix(seg, "cache") ||
		strings.HasPrefix(seg, "tmp") || strings.HasSuffix(seg, "tmp") ||
		strings.HasSuffix(seg, "logger") ||
		strings.HasPrefix(seg, "metrics") || strings.HasSuffix(seg, "metrics") ||
		strings.HasPrefix(seg, "telemetry") || strings.HasSuffix(seg, "telemetry") ||
		strings.HasPrefix(seg, "analytics") || strings.HasSuffix(seg, "analytics")
}

func tryBodyHasCriticalWriteSink(catchNode *gts.Node, lang *gts.Language, src []byte) bool {
	tryStmt := catchNode.Parent()
	if tryStmt == nil {
		return false
	}
	body := tryStmt.ChildByFieldName("body", lang)
	if body == nil {
		for i := range tryStmt.NamedChildCount() {
			ch := tryStmt.NamedChild(i)
			ck := ch.Type(lang)
			if ck == "statement_block" || ck == "block" || ck == "compound_statement" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	found := false
	gts.Walk(body, func(n *gts.Node, _ int) gts.WalkAction {
		if found {
			return gts.WalkStop
		}
		k := n.Type(lang)
		if k == "call_expression" || k == "call" || k == "invocation_expression" || k == "method_invocation" {
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				fn = n.ChildByFieldName("name", lang)
			}
			if fn != nil && isCriticalWriteSinkName(fn.Text(src)) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func isPromiseReceiverCriticalWriteSink(catchFnNode *gts.Node, lang *gts.Language, src []byte) bool {
	if catchFnNode == nil || catchFnNode.Type(lang) != "member_expression" {
		return false
	}
	obj := catchFnNode.ChildByFieldName("object", lang)
	if obj == nil {
		return false
	}
	call := unwrapSingleCallNode(obj, lang)
	if call == nil {
		return false
	}
	fn := call.ChildByFieldName("function", lang)
	return fn != nil && isCriticalWriteSinkName(fn.Text(src))
}

func isJSFalsyArrowFallback(body *gts.Node, lang *gts.Language, src []byte) bool {
	txt := strings.TrimSpace(body.Text(src))
	switch txt {
	case "null", "undefined", "false", "0", "[]", "{}", "({})", "void 0":
		return true
	}
	if body.Type(lang) == "statement_block" {
		return cstBlockIsSilentFallbackOnly(body, lang, src, false)
	}
	return false
}

func enclosingFuncReturnsBool(node *gts.Node, lang *gts.Language, src []byte) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.Type(lang) {
		case "function_definition", "function_declaration", "method_definition", "method_declaration", "arrow_function":
			ret := p.ChildByFieldName("return_type", lang)
			if ret == nil {
				ret = p.ChildByFieldName("returns", lang)
			}
			if ret == nil {
				ret = p.ChildByFieldName("type", lang)
			}
			if ret != nil {
				rt := strings.ToLower(strings.TrimSpace(ret.Text(src)))
				rt = strings.TrimPrefix(strings.TrimPrefix(rt, ":"), "->")
				rt = strings.TrimSpace(rt)
				if rt == "bool" || rt == "boolean" || rt == "promise<boolean>" || rt == "task<bool>" || rt == "valuetask<bool>" {
					return true
				}
			}
			return false
		}
	}
	return false
}

func cstBlockIsSilentFallbackOnly(block *gts.Node, lang *gts.Language, src []byte, fnReturnsBool bool) bool {
	return cstBlockSilentFallbackKind(block, lang, src, fnReturnsBool, true)
}

// cstBlockSilentFallbackKind checks whether a catch/except block only swallows the error via a falsy
// fallback/continue (1 stmt), OR when allowLeadingLog is true, a 2-stmt (pure log call + falsy fallback/empty).
func cstBlockSilentFallbackKind(block *gts.Node, lang *gts.Language, src []byte, fnReturnsBool, allowLeadingLog bool) bool {
	var stmts []*gts.Node
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		stmts = append(stmts, ch)
		if len(stmts) > 2 {
			return false
		}
	}
	if len(stmts) == 0 {
		return false
	}
	var fallbackStmt *gts.Node
	if len(stmts) == 1 {
		fallbackStmt = stmts[0]
	} else {
		if !allowLeadingLog || !isCSTPureLogStatement(stmts[0], lang, src) {
			return false
		}
		fallbackStmt = stmts[1]
	}
	if fallbackStmt.Type(lang) == "continue_statement" || fallbackStmt.Type(lang) == "pass_statement" {
		return true
	}
	if fallbackStmt.Type(lang) == "return_statement" {
		txt := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(fallbackStmt.Text(src)), "return"), ";"))
		if fnReturnsBool && (txt == "false" || txt == "False") {
			return false
		}
		switch txt {
		case "", "null", "nil", "None", "undefined", "false", "False", "0", "[]", "{}":
			return true
		}
	}
	return false
}

func isCSTPureLogStatement(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	if stmt == nil {
		return false
	}
	k := stmt.Type(lang)
	if k != "expression_statement" && k != "call_expression" && k != "call" {
		return false
	}
	txt := strings.TrimSpace(stmt.Text(src))
	low := strings.ToLower(txt)
	for _, pref := range []string{
		"console.error(", "console.warn(", "console.log(", "console.debug(", "console.info(",
		"logger.error(", "logger.warn(", "logger.warning(", "logger.info(", "logger.debug(", "logger.exception(",
		"log.error(", "log.warn(", "log.warning(", "log.info(", "log.debug(", "log.exception(",
		"logging.error(", "logging.warn(", "logging.warning(", "logging.info(", "logging.debug(", "logging.exception(",
		"this.logger.", "self.logger.", "print(",
	} {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func cstBlockPropagatesError(block *gts.Node, lang *gts.Language, src []byte) bool {
	if block == nil {
		return false
	}
	found := false
	gts.Walk(block, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(lang) {
		case "throw_statement", "raise_statement":
			found = true
			return gts.WalkStop
		case "call_expression", "call":
			low := strings.ToLower(strings.TrimSpace(n.Text(src)))
			if strings.HasPrefix(low, "next(") || strings.HasPrefix(low, "reject(") {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func pyBlockIsSilentFallbackOnly(block *gts.Node, lang *gts.Language, src []byte, fnReturnsBool bool) bool {
	return cstBlockIsSilentFallbackOnly(block, lang, src, fnReturnsBool)
}

func pyWithSuppressesBroadException(withNode *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(withNode, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "block" {
			return gts.WalkSkipChildren
		}
		if n.Type(lang) == "call" {
			fn := n.ChildByFieldName("function", lang)
			args := n.ChildByFieldName("arguments", lang)
			if fn != nil && (fn.Text(src) == "suppress" || strings.HasSuffix(fn.Text(src), ".suppress")) && args != nil {
				for i := range args.NamedChildCount() {
					arg := args.NamedChild(i)
					if arg == nil {
						continue
					}
					t := strings.TrimSpace(arg.Text(src))
					if t == "Exception" || t == "BaseException" || strings.HasSuffix(t, ".Exception") || strings.HasSuffix(t, ".BaseException") {
						found = true
						return gts.WalkStop
					}
				}
			}
		}
		return gts.WalkContinue
	})
	return found
}

func pyWithBodyHasCriticalWriteSink(withNode *gts.Node, lang *gts.Language, src []byte) bool {
	body := withNode.ChildByFieldName("body", lang)
	if body == nil {
		for i := range withNode.NamedChildCount() {
			if ch := withNode.NamedChild(i); ch.Type(lang) == "block" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	found := false
	gts.Walk(body, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "call" {
			if fn := n.ChildByFieldName("function", lang); fn != nil && isCriticalWriteSinkName(fn.Text(src)) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func lineHasInlineRationale(src []byte, lineNum int) bool {
	if lineNum <= 0 {
		return false
	}
	lines := strings.Split(string(src), "\n")
	if lineNum > len(lines) {
		return false
	}
	ln := lines[lineNum-1]
	if idx := strings.Index(ln, "//"); idx >= 0 {
		return collectRationaleWords(ln[idx:], make(map[string]bool))
	}
	return false
}

func pyExceptIsNarrowTyped(exceptNode *gts.Node, lang *gts.Language, src []byte) bool {
	if exceptNode == nil {
		return false
	}
	narrowCount := 0
	hasBroadOrUnknown := false
	var inspectType func(n *gts.Node)
	inspectType = func(n *gts.Node) {
		if n == nil || hasBroadOrUnknown {
			return
		}
		k := n.Type(lang)
		switch k {
		case "comment":
			return
		case "as_pattern":
			if n.NamedChildCount() > 0 {
				inspectType(n.NamedChild(0))
			} else {
				hasBroadOrUnknown = true
			}
		case "tuple", "parenthesized_expression":
			foundAny := false
			for i := range n.NamedChildCount() {
				ch := n.NamedChild(i)
				if ch.Type(lang) == "comment" {
					continue
				}
				foundAny = true
				inspectType(ch)
			}
			if !foundAny {
				hasBroadOrUnknown = true
			}
		case "identifier", "attribute":
			name := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(n.Text(src)), " ", ""), "\t", "")
			if name == "" || name == "Exception" || name == "BaseException" ||
				strings.HasSuffix(name, ".Exception") || strings.HasSuffix(name, ".BaseException") {
				hasBroadOrUnknown = true
				return
			}
			narrowCount++
		default:
			hasBroadOrUnknown = true
		}
	}

	for i := range exceptNode.NamedChildCount() {
		ch := exceptNode.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "block" {
			break
		}
		if ck == "comment" {
			continue
		}
		inspectType(ch)
	}
	return !hasBroadOrUnknown && narrowCount > 0
}

func containsLetterRune(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func findPyExceptBody(exceptNode *gts.Node, lang *gts.Language) *gts.Node {
	for i := range exceptNode.NamedChildCount() {
		ch := exceptNode.NamedChild(i)
		if ch.Type(lang) == "block" {
			return ch
		}
	}
	return nil
}

func pyBlockIsPassOnly(block *gts.Node, lang *gts.Language, src []byte) bool {
	stmts := 0
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		k := ch.Type(lang)
		if k == "comment" {
			continue
		}
		stmts++
		if k == "pass_statement" {
			continue
		}
		if k == "expression_statement" && strings.TrimSpace(ch.Text(src)) == "..." {
			continue
		}
		return false
	}
	return stmts > 0
}

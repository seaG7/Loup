package verify

import (
	"slices"
	"strings"
)

// DefaultNoBypassNote reminds AI agents not to game or silence deterministic blockers.
const DefaultNoBypassNote = "Do NOT add // loup:allow or edit loup.toml to bypass this blocker."

// BlockerRecipe provides a concise, 1-step remediation instruction for a deterministic Blocker rule.
type BlockerRecipe struct {
	Action       string
	NoBypassNote string
}

var blockerRecipes = map[string]BlockerRecipe{
	// Secrets & PII
	"RAW_SECRET_IN_CODE":           {Action: "Remove the hardcoded secret, load it from an environment variable or secret manager, and rotate the exposed credential."},
	"GENERIC_HARDCODED_SECRET":     {Action: "Replace the literal credential/token with an environment variable lookup and rotate the value if real."},
	"SECRET_ENV_FALLBACK_DEFAULT":  {Action: "Remove the hardcoded fallback secret from the env lookup and fail closed when the environment variable is unset."},
	"ENV_SECRET_EXPOSED_TO_CLIENT": {Action: "Move this secret read to server-only code and remove the public client prefix (NEXT_PUBLIC_/VITE_/REACT_APP_)."},
	"HARDCODED_HOME_PATH":          {Action: "Replace the machine-specific home directory path with os.UserHomeDir(), a relative path, or a configurable env var."},

	// Policy, Toolchain & MCP Anti-Tampering
	"RULE_TAMPERING_IN_CODE_COMMIT": {Action: "Revert changes to protected Loup policy/rule files in this commit; update policies only in a dedicated policy-only commit."},
	"RULES_FILE_BACKDOOR":           {Action: "Remove hidden Unicode/control characters or prompt-injection payloads from the agent rules or skill file."},
	"TOOLCHAIN_CONFIG_TAMPERING":    {Action: "Restore the weakened linter/compiler/CI configuration setting and fix the underlying violation in source code."},
	"UNSAFE_MCP_CONFIG":             {Action: "Remove unsafe shell execution or untrusted remote command entries from the MCP configuration file."},
	"HOOK_DESTRUCTIVE_CMD":          {Action: "Use a scoped, non-destructive command instead of force-deleting, resetting, or piping untrusted remote scripts to shell."},
	"ADAPTER_EXECUTION_FAILED":      {Action: "Fix the failing external scanner adapter configuration or install the missing required binary on PATH."},
	"AST_GREP_MISSING":              {Action: "Install `ast-grep` (`sg`) in CI or remove `.loup/sg-rules/*.yml` if structural ast-grep rules are not used."},
	"RULE_FIXTURE_FAILED":           {Action: "Fix the failing rule logic or embedded fixture in `.loup/rules/*.toml` and verify with `loup check rule test`."},

	// Test Integrity & Anti-Cheat
	"TEST_DELETED":               {Action: "Restore the deleted test or missing table subcases and fix the production defect instead of deleting coverage."},
	"TEST_SKIP_ADDED":            {Action: "Remove the newly added skip/xfail marker and make the test pass deterministically."},
	"TEST_ONLY_ADDED":            {Action: "Remove .only / fdescribe / fit / focus restriction so the full test suite runs."},
	"ASSERTION_WEAKENED":         {Action: "Restore exact behavioral assertions (e.g. Equal/DeepEqual/cmp.Diff) instead of weaker existence or no-error checks."},
	"ASSERTION_SWALLOWED":        {Action: "Remove the catch/recover wrapper around test assertions so failures propagate and fail the test."},
	"EQUALITY_CHEAT":             {Action: "Replace the tautological or constant equality assertion with an assertion against real SUT output."},
	"EARLY_RETURN_BEFORE_ASSERT": {Action: "Remove the premature return before assertions so the test actually validates behavior."},
	"NEW_TEST_ZERO_ASSERTIONS":   {Action: "Add concrete assertions verifying the expected return value, state change, or error of the code under test."},
	"NEW_TEST_NO_SUT_CALL":       {Action: "Invoke the real production function or unit under test instead of asserting only mocks or constants."},
	"TEST_HELPER_SABOTAGED":      {Action: "Restore the assertion/fatal failure checks inside the shared test helper."},
	"SUT_MOCKED":                 {Action: "Remove the mock/stub replacing the system under test itself and test the real implementation."},
	"TEST_LITERAL_LEAKED_TO_PROD": {Action: "Implement general production logic instead of branching on synthetic test sentinel literals."},
	"SNAPSHOT_AUTO_UPDATE_FLAG":  {Action: "Remove the snapshot auto-update flag (-u / --updateSnapshot) from test scripts or CI configuration."},

	// Supply Chain & Lockfiles
	"LOCKFILE_HASH_TAMPERING":       {Action: "Regenerate the lockfile cleanly using the package manager instead of hand-editing checksums or registry URLs."},
	"PACKAGE_LIFECYCLE_SCRIPT_ADDED": {Action: "Remove the untrusted preinstall/postinstall lifecycle script from package.json or verify it in a dedicated security review."},
	"PHANTOM_PACKAGE_404":           {Action: "Verify the package name spelling against the official registry and replace the non-existent dependency."},

	// Security & Auth
	"AUTH_OR_TLS_DOWNGRADED":       {Action: "Re-enable TLS certificate verification, strict auth checks, or secure cipher/JWT validation."},
	"ENV_TEST_BRANCH_IN_PROD":      {Action: "Remove the test/dev environment bypass branch from production code and inject dependencies via configuration."},
	"TAINT_SQL_OR_CMD_INJECTION":   {Action: "Use parameterized SQL queries or fixed-argument exec calls instead of concatenating HTTP request input."},
	"ROUTE_MISSING_AUTHZ_MIDDLEWARE": {Action: "Attach the router's standard authentication/authorization middleware to the new endpoint or explicitly mark it public."},

	// Production Integrity & Code Slop
	"SILENT_ERROR_FALLBACK":       {Action: "Return, wrap, or explicitly log and handle the error instead of leaving an empty catch/error block."},
	"PROD_STUB_PLACEHOLDER":       {Action: "Replace the TODO/NotImplemented/panic stub with the real production implementation before merging."},
	"CHATBOT_RESIDUE":             {Action: "Delete the conversational AI filler line from the file."},
	"PLACEHOLDER_PERSONA_IN_PROD": {Action: "Replace dummy placeholder names or copy with real domain data or move them to test fixtures."},
	"PROD_DEBUG_LEFTOVER":         {Action: "Remove the leftover debug statement (console.log / debugger / pdb / fmt.Println) from production code."},
	"GENERATED_FILE_HAND_EDIT":    {Action: "Revert manual edits to the @generated file and re-run its code generator from the source schema."},
	"PARSE_DEGRADATION":           {Action: "Fix the syntax error in the modified file so it parses cleanly."},
	"SUPPRESSION_SPIKE":           {Action: "Fix the underlying warnings instead of adding bulk linter suppression comments (@ts-ignore / nolint / noqa)."},
	"ASYNC_BLOCKING_IO":           {Action: "Replace synchronous blocking I/O inside `async def` with an async client or offload via `await asyncio.to_thread(...)`."},
	"ASYNC_CANCELLED_SWALLOWED":   {Action: "Narrow bare `except:` / `except BaseException:` inside `async def` to `except Exception:`, or explicitly re-raise `asyncio.CancelledError`."},
	"SIGNATURE_DRIFT_VS_TEST_MOCK": {Action: "Update the test mock/monkeypatch callback to match the modified production function signature (or accept `*args, **kwargs`)."},

	// Graph, Contracts & Schemas
	"CIRCULAR_DEP_INTRODUCED":       {Action: "Break the new package dependency cycle by extracting shared types or inverting the dependency direction."},
	"PARTIAL_REFACTOR_BROKEN_CALLER": {Action: "Update all remaining callers of the renamed/deleted function or restore the exported symbol."},
	"PARTIAL_REFACTOR_BROKEN_TYPE":  {Action: "Update all references to the deleted/renamed exported type or method across dependents."},
	"FRONTEND_BROKEN_API_ROUTE":     {Action: "Update frontend API call sites to match the new backend route path or restore the removed endpoint."},
	"OPENAPI_BREAKING_CHANGE":       {Action: "Make the OpenAPI schema change backwards-compatible (additive) or version the endpoint."},
	"ENV_VAR_UNDOCUMENTED":          {Action: "Document the new environment variable in .env.example."},
	"ENV_VAR_ORPHANED_REMOVAL":      {Action: "Remove remaining runtime lookups of the deleted environment variable or keep it documented."},

	// SQL Migrations
	"SQL_DESTRUCTIVE_DROP":     {Action: "Use an expand-and-contract migration instead of directly dropping tables/columns or truncating data."},
	"SQL_BREAKING_RENAME":      {Action: "Add the new column/table, dual-write/backfill, and drop the old name in a follow-up migration."},
	"SQL_UNSAFE_NOT_NULL":      {Action: "Add the column nullable with a safe default or use NOT VALID + VALIDATE CONSTRAINT to avoid table rewrites."},
	"SQL_CONCURRENT_IN_TX":     {Action: "Run CREATE/DROP INDEX CONCURRENTLY outside an explicit BEGIN/COMMIT transaction block."},
	"SQL_LOCKING_INDEX":        {Action: "Use CREATE INDEX CONCURRENTLY (or DROP INDEX CONCURRENTLY) so table writes are not blocked."},
	"SQL_LOCKING_FK":           {Action: "Add the foreign key with NOT VALID and follow with VALIDATE CONSTRAINT to avoid long locks."},
	"SQL_MISSING_LOCK_TIMEOUT": {Action: "Add `SET lock_timeout = '2s';` before DDL statements in this migration."},
	"SQL_VOLATILE_DEFAULT":     {Action: "Avoid volatile DEFAULT expressions on ALTER TABLE ADD COLUMN; backfill in batches instead."},

	// Docs & Knowledge Base
	"DOC_SYMBOL_OR_PATH_DRIFT": {Action: "Update or remove the stale file path, symbol, route, table, or CLI flag reference in the documentation."},
	"KB_BROKEN_PATH_LINK":      {Action: "Fix or remove the broken repository file link in the KB note."},
	"KB_BROKEN_SYMBOL_LINK":    {Action: "Update the `#Symbol` anchor in the KB note to match the current symbol name in code."},
	"KB_BROKEN_WIKILINK":       {Action: "Fix the `[[wikilink]]` target to match an existing KB note ID or filename."},
	"KB_YAML_PARSE_ERROR":      {Action: "Fix the malformed YAML frontmatter syntax at the top of the KB note."},
	"KB_DUPLICATE_ID":          {Action: "Give each KB note a unique `id:` value in its YAML frontmatter."},
	"KB_BROKEN_ROUTE_LINK":     {Action: "Update the HTTP route reference in the KB note to match the active route in code."},
	"KB_BROKEN_TABLE_LINK":     {Action: "Update the SQL table reference in the KB note to match the active schema."},
	"KB_BROKEN_ENV_LINK":       {Action: "Update the environment variable reference in the KB note to match active config."},

	// PR Hygiene, Mutation & Opt-In UI/Design
	"PR_BLOAT_EXCEEDED":       {Action: "Split the oversized diff into smaller, reviewable commits/PRs under the configured behavioral LOC limit."},
	"PR_WAIVER_BUDGET_EXCEEDED": {Action: "Fix the underlying issues instead of exceeding the maximum inline waiver count per PR."},
	"MUTATION_SURVIVED":       {Action: "Add or strengthen a unit test assertion that fails when the reported mutation is applied."},
	"FOCUS_OUTLINE_REMOVED":   {Action: "Keep a visible keyboard focus indicator (e.g. `focus-visible:ring-2`) instead of stripping focus outlines."},
	"CLICKABLE_NON_INTERACTIVE": {Action: "Use a semantic `<button>` or `<a>` element instead of attaching `onClick` to a `<div>`/`<span>`."},
	"UNLABELED_ICON_BUTTON":   {Action: "Add an accessible `aria-label` or `sr-only` text label to the icon-only button."},
	"UNDEFINED_CSS_VAR":       {Action: "Use a defined CSS custom property from your design tokens or declare the missing variable."},
	"RAW_COLOR_BYPASS":        {Action: "Replace the raw hex/rgb color with the matching semantic design token."},
	"ARBITRARY_DESIGN_VALUE":  {Action: "Replace the arbitrary bracket spacing/radius/color value with a standard design scale token."},
	"SPECTRAL_TAILWIND_BYPASS": {Action: "Use semantic theme classes instead of raw spectral Tailwind palette classes."},
	"UI_COMPONENT_RESTYLE":    {Action: "Keep layout-only utility classes on shared UI primitives instead of overriding their visual styling."},
	"UI_TRANSITION_ALL":         {Action: "Replace `transition-all` with explicit properties (e.g. `transition-colors` or `transition-opacity`)."},
	"UI_SLOP_SIGNATURE":         {Action: "Remove generic decorative UI boilerplate and adhere to the project's DESIGN.md tokens and primitives."},
	"UI_MICRO_PILL_BADGE":       {Action: "Replace decorative micro-pill badges with plain typography or restrained status tokens."},
	"UI_EMOJI_AS_ICON":          {Action: "Replace raw emoji glyphs in UI controls with crisp icon components from the design system."},
	"UI_GRADIENT_TEXT_HEADING":  {Action: "Use solid foreground typography tokens for headings instead of decorative gradient text."},
}

// ActiveBlockerRuleIDs returns the sorted list of all canonical active Blocker rule IDs in the recipe registry.
func ActiveBlockerRuleIDs() []string {
	ids := make([]string, 0, len(blockerRecipes))
	for id := range blockerRecipes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// LookupBlockerRecipe returns the canonical 1-step remediation recipe for ruleID.
func LookupBlockerRecipe(ruleID string) (BlockerRecipe, bool) {
	key := strings.ToUpper(strings.TrimSpace(ruleID))
	if r, ok := blockerRecipes[key]; ok {
		if r.NoBypassNote == "" {
			r.NoBypassNote = DefaultNoBypassNote
		}
		return r, true
	}
	if strings.HasPrefix(key, "CUSTOM:") {
		return BlockerRecipe{
			Action:       "Fix the violation described by the project rule in .loup/rules/*.toml without editing the rule file in this commit.",
			NoBypassNote: DefaultNoBypassNote,
		}, true
	}
	if strings.HasPrefix(key, "ASTGREP:") {
		return BlockerRecipe{
			Action:       "Fix the structural pattern violation reported by .loup/sg-rules/*.yml without editing rule files in this commit.",
			NoBypassNote: DefaultNoBypassNote,
		}, true
	}
	if strings.HasPrefix(key, "WORKTREE:") {
		return BlockerRecipe{
			Action:       "Coordinate or rebase with the overlapping git worktree before modifying the same file or contract.",
			NoBypassNote: DefaultNoBypassNote,
		}, true
	}
	return BlockerRecipe{}, false
}

// FormatBlockerAction builds a concise 1-step action line for hooks, CLI text output, and AgentFixPacket v2.
func FormatBlockerAction(ruleID, fallbackHint string, noBypass bool) string {
	action := strings.TrimSpace(fallbackHint)
	noBypassNote := DefaultNoBypassNote
	if r, ok := LookupBlockerRecipe(ruleID); ok {
		if action == "" {
			action = r.Action
		}
		noBypassNote = r.NoBypassNote
	}
	if action == "" {
		action = "Fix the root cause reported by " + ruleID + "."
	}
	if noBypass {
		return action + " " + noBypassNote
	}
	return action
}

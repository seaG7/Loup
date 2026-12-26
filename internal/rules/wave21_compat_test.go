package rules

import (
	"strings"
	"testing"
)

func TestWave21_DeprecatedRemovedKindsGracefulSkipAndAntiNeutering(t *testing.T) {
	// 1. Legacy ui_slop / copy_slop rules without active enforcement fields are skipped cleanly alongside active rules.
	legacyTOML := `
[[rules]]
id = "LEGACY_UI_SLOP"
kind = "ui_slop"
scope = ["src/ui/**"]
severity = "advisory"
message = "Deprecated UI slop rule"

[[rules]]
id = "LEGACY_COPY_SLOP"
kind = "copy_slop"
scope = ["docs/**"]
severity = "advisory"
message = "Deprecated copy slop rule"

[[rules]]
id = "LEGACY_TEXT_SLOP"
kind = "text_slop"
scope = ["docs/**"]
severity = "advisory"
message = "Deprecated text slop rule"

[[rules]]
id = "ACTIVE_BOUNDARY"
kind = "boundary_deny"
scope = ["internal/model/**"]
deny_targets = ["internal/verify/**"]
severity = "blocker"
message = "Model must not import verify"
`
	specs, warnings, err := ParseBytesWithWarnings(".loup/rules/legacy.toml", []byte(legacyTOML))
	if err != nil {
		t.Fatalf("expected legacy ui_slop/copy_slop/text_slop to skip cleanly without error, got: %v", err)
	}
	if len(specs) != 1 || specs[0].ID != "ACTIVE_BOUNDARY" {
		t.Fatalf("expected 1 active rule ACTIVE_BOUNDARY, got %+v", specs)
	}
	if len(warnings) != 3 {
		t.Fatalf("expected 3 deprecation notices, got %v", warnings)
	}

	// 2. Anti-neutering security guard: flipping a real boundary_deny / path_guard blocker's kind to ui_slop MUST hard-error!
	neuterTOML := `
[[rules]]
id = "COVERT_NEUTER"
kind = "ui_slop"
scope = ["internal/model/**"]
deny_targets = ["internal/verify/**"]
severity = "blocker"
message = "Attempt to disable boundary rule by changing kind"
`
	if _, err := ParseBytes(".loup/rules/neuter.toml", []byte(neuterTOML)); err == nil || !strings.Contains(err.Error(), "cannot carry active enforcement fields") {
		t.Fatalf("expected covert neutering guard error, got: %v", err)
	}
	neuterPathGuardTOML := `
[[rules]]
id = "COVERT_PATH_GUARD_NEUTER"
kind = "ui_slop"
scope = ["secrets/**"]
severity = "blocker"
message = "Attempt to disable path_guard blocker by flipping kind"
`
	if _, err := ParseBytes(".loup/rules/neuter_pg.toml", []byte(neuterPathGuardTOML)); err == nil || !strings.Contains(err.Error(), "cannot carry active enforcement fields") {
		t.Fatalf("expected path_guard blocker neutering guard error, got: %v", err)
	}

	// 3. Unknown typo kind must still fail closed.
	typoTOML := `
[[rules]]
id = "TYPO_RULE"
kind = "bogus_kind"
scope = ["src/**"]
severity = "advisory"
`
	if _, err := ParseBytes(".loup/rules/typo.toml", []byte(typoTOML)); err == nil || !strings.Contains(err.Error(), "unsupported rule kind") {
		t.Fatalf("expected unsupported rule kind error, got: %v", err)
	}
}

package rules

import (
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/model"
)

// PackMeta describes a built-in opt-in Anti-AI-Slop pack (`verify.packs` in loup.toml).
type PackMeta struct {
	Name        string           `json:"name"`
	Kind        string           `json:"kind"` // declarative | preset
	Description string           `json:"description"`
	Rules       []model.RuleSpec `json:"rules,omitzero"`
}

var builtinPackRuleIDs = map[string]bool{
	"UI_SLOP_SIGNATURE":        true,
	"UI_MICRO_PILL_BADGE":      true,
	"UI_EMOJI_AS_ICON":         true,
	"UI_TRANSITION_ALL":        true,
	"UI_GRADIENT_TEXT_HEADING": true,
}

// canonicalRuleID emits built-in pack IDs (and ejected overrides of pack IDs) WITHOUT `CUSTOM:`,
// while user-authored custom rules retain the `"CUSTOM:" + r.ID` prefix.
func canonicalRuleID(r model.RuleSpec) string {
	if strings.HasPrefix(r.Origin, "pack:") || builtinPackRuleIDs[strings.ToUpper(strings.TrimSpace(r.ID))] {
		return strings.ToUpper(strings.TrimSpace(r.ID))
	}
	return "CUSTOM:" + r.ID
}

// BuiltinPacks returns all built-in opt-in Anti-AI-Slop packs in deterministic order.
func BuiltinPacks() []PackMeta {
	return []PackMeta{
		{
			Name:        "code-slop-strict",
			Kind:        "preset",
			Description: "Built-in Go threshold preset promoting PROD_DEBUG_LEFTOVER to blocker on production code",
		},
	}
}

// GetPack returns the built-in pack metadata by name (case-insensitive).
func GetPack(name string) (PackMeta, bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range BuiltinPacks() {
		if p.Name == low {
			return p, true
		}
	}
	return PackMeta{}, false
}

// ResolveActiveRulesWithPacks combines active BaseRef `verify.packs` rules with `.loup/rules/*.toml`
// custom rules. When an ejected rule in `.loup/rules/*.toml` shares a canonical ID with a built-in
// pack rule, the user's ejected rule cleanly REPLACES the built-in rule (zero duplicates!).
func ResolveActiveRulesWithPacks(activePacks []string, customRules []model.RuleSpec) []model.RuleSpec {
	overridden := make(map[string]bool, len(customRules))
	for _, cr := range customRules {
		overridden[strings.ToUpper(strings.TrimSpace(cr.ID))] = true
	}

	var combined []model.RuleSpec
	seenPack := make(map[string]bool)
	for _, pkName := range activePacks {
		low := strings.ToLower(strings.TrimSpace(pkName))
		if seenPack[low] {
			continue
		}
		seenPack[low] = true
		pk, ok := GetPack(low)
		if !ok || pk.Kind != "declarative" {
			continue
		}
		for _, r := range pk.Rules {
			if overridden[strings.ToUpper(strings.TrimSpace(r.ID))] {
				continue // User ejected & customized this rule in .loup/rules/*.toml!
			}
			combined = append(combined, r)
		}
	}
	combined = append(combined, customRules...)
	return combined
}

// EjectPackTOML renders a declarative built-in pack as editable `.loup/rules/<pack>.toml`
// complete with embedded `[[rules.tests]]` fixtures.
func EjectPackTOML(packName string) (string, error) {
	pk, ok := GetPack(packName)
	if !ok {
		return "", fmt.Errorf("unknown pack %q (available: code-slop-strict)", packName)
	}
	if pk.Kind != "declarative" {
		return "", fmt.Errorf("pack %q is a built-in Go threshold preset (configure via verify.packs & verify.disabled_rules in loup.toml; nothing to eject)", pk.Name)
	}
	rf := ruleFile{Rules: pk.Rules}
	raw, err := toml.Marshal(rf)
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("# Ejected from Loup built-in pack %q\n# Edit scopes, severities (advisory -> blocker), or thresholds; rules with matching IDs replace built-in pack rules cleanly.\n\n", pk.Name)
	return header + string(raw), nil
}

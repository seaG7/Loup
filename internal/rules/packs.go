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
	"UI_SLOP_SIGNATURE":       true,
	"UI_MICRO_PILL_BADGE":     true,
	"UI_EMOJI_AS_ICON":        true,
	"UI_TRANSITION_ALL":       true,
	"UI_GRADIENT_TEXT_HEADING": true,
	"COPY_PROSE_TIMES_SIGN":   true,
	"COPY_HEADING_EMOJI_SPAM": true,
	"COPY_SLOP_CLUSTER":       true,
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
	uiScope := []string{"**/*.tsx", "**/*.jsx", "**/*.vue", "**/*.svelte", "**/*.astro", "**/*.html"}
	copyScope := []string{"**/*.md", "**/*.mdx", "**/*.tsx", "**/*.jsx", "**/locales/**/*.json", "**/i18n/**/*.json"}
	return []PackMeta{
		{
			Name:        "ui-slop",
			Kind:        "declarative",
			Description: "Composite UI slop detector (neon/purple gradients, blur orbs, pulsing micro-pills, hype emojis, transition-all) — Advisory by default",
			Rules: []model.RuleSpec{
				{
					ID:           "UI_SLOP_SIGNATURE",
					Description:  "Composite multi-family AI UI slop signature (fires 1 consolidated finding when score >= 3.0 across >= 2 families)",
					Kind:         model.RuleUISlop,
					SlopMode:     "cluster",
					Scope:        uiScope,
					ExcludeTests: true,
					MinScore:     3.0,
					MinFamilies:  2,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Component exhibits composite AI-slop UI signature",
					FixHint:      "Use project semantic tokens and restrained visual hierarchy instead of generic neon gradients, blur orbs, and pulsing micro-pills.",
					Origin:       "pack:ui-slop",
					Tests: []model.RuleTestFixture{
						{
							Name:        "catches_wave1_slop_hero",
							FromFile:    "app/page.tsx",
							Code:        "<div className=\"blur-3xl backdrop-blur-md\"><span className=\"rounded-full text-xs animate-pulse\">✨ Уже в проде</span><h1 className=\"bg-clip-text text-transparent from-indigo-500\">10x faster</h1></div>",
							ShouldMatch: true,
						},
						{
							Name:        "allows_clean_semantic_ui",
							FromFile:    "app/page.tsx",
							Code:        "<div className=\"bg-background text-foreground p-4\"><img className=\"rounded-full h-8 w-8\" alt=\"avatar\" /><h1 className=\"text-2xl font-semibold\">Dashboard</h1></div>",
							ShouldMatch: false,
						},
					},
				},
				{
					ID:           "UI_MICRO_PILL_BADGE",
					Description:  "Decorative eyebrow micro-pill badge (`rounded-full` + `text-xs` + pulsing dot or promo label)",
					Kind:         model.RuleUISlop,
					SlopMode:     "micro_pill_badge",
					Scope:        uiScope,
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Decorative AI-slop eyebrow micro-pill badge detected",
					FixHint:      "Remove pulsing/promotional micro-pill badges or replace with plain metadata text.",
					Origin:       "pack:ui-slop",
					Tests: []model.RuleTestFixture{
						{
							Name:        "catches_pulsing_micro_pill",
							FromFile:    "components/Hero.tsx",
							Code:        "<span className=\"inline-flex rounded-full border px-3 py-1 text-xs\"><span className=\"animate-pulse\" />Уже в проде</span>",
							ShouldMatch: true,
						},
						{
							Name:        "allows_normal_avatar",
							FromFile:    "components/Avatar.tsx",
							Code:        "<img className=\"rounded-full h-10 w-10\" src=\"/u.png\" alt=\"User\" />",
							ShouldMatch: false,
						},
					},
				},
				{
					ID:           "UI_EMOJI_AS_ICON",
					Description:  "Raw hype Unicode emojis (🚀✨⚡🔥🎯💡) used as UI icons",
					Kind:         model.RuleUISlop,
					SlopMode:     "ui_emoji_icon",
					Scope:        uiScope,
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Raw Unicode hype emoji used as UI icon",
					FixHint:      "Use the project's SVG icon set instead of decorative emojis in buttons/cards/badges.",
					Origin:       "pack:ui-slop",
				},
				{
					ID:           "UI_TRANSITION_ALL",
					Description:  "Broad `transition-all` utility instead of explicit GPU-friendly transitions",
					Kind:         model.RuleUISlop,
					SlopMode:     "transition_all",
					Scope:        uiScope,
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "`transition-all` animates layout properties unnecessarily",
					FixHint:      "Replace `transition-all` with `transition-colors` or `transition-opacity`.",
					Origin:       "pack:ui-slop",
				},
				{
					ID:           "UI_GRADIENT_TEXT_HEADING",
					Description:  "Gradient-clipped headline (`bg-clip-text text-transparent`) on h1-h3",
					Kind:         model.RuleUISlop,
					SlopMode:     "gradient_text_heading",
					Scope:        uiScope,
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Gradient-clipped headline (`bg-clip-text text-transparent`) detected",
					FixHint:      "Use solid high-contrast semantic text color (`text-foreground`) for headings.",
					Origin:       "pack:ui-slop",
				},
			},
		},
		{
			Name:        "copy-slop",
			Kind:        "declarative",
			Description: "EN+RU AI copy-slop detector (decorative Word × Word, heading emoji spam, multi-family cliché/parallelism/em-dash cluster) — Advisory by default",
			Rules: []model.RuleSpec{
				{
					ID:           "COPY_PROSE_TIMES_SIGN",
					Description:  "Decorative multiplication sign '×' (U+00D7) between prose words (exempts 1920×1080, width × height, and close buttons)",
					Kind:         model.RuleTextSlop,
					SlopMode:     "prose_times_sign",
					Scope:        copyScope,
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Avoid decorative multiplication sign '×' between prose words",
					FixHint:      "Use plain conjunctions or natural separators instead of '×'.",
					Origin:       "pack:copy-slop",
					Tests: []model.RuleTestFixture{
						{
							Name:        "catches_russian_times_sign",
							FromFile:    "README.md",
							Code:        "Скорость × Качество для вашей команды",
							ShouldMatch: true,
						},
						{
							Name:        "allows_dimensions_and_close_button",
							FromFile:    "README.md",
							Code:        "Canvas 1920×1080 (width × height) and <button aria-label=\"Close\">×</button>",
							ShouldMatch: false,
						},
					},
				},
				{
					ID:           "COPY_HEADING_EMOJI_SPAM",
					Description:  "Decorative emoji spam at the start of Markdown headings (>=2) or bullets (>=3)",
					Kind:         model.RuleTextSlop,
					SlopMode:     "heading_emoji_spam",
					Scope:        []string{"**/*.md", "**/*.mdx"},
					ExcludeTests: true,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Decorative emoji spam in Markdown headings or bullet lists",
					FixHint:      "Remove decorative emojis from headings and list items.",
					Origin:       "pack:copy-slop",
				},
				{
					ID:           "COPY_SLOP_CLUSTER",
					Description:  "Composite EN+RU AI prose cluster (score >= 3.0 across >= 2 families; never fires on a single word or single em-dash)",
					Kind:         model.RuleTextSlop,
					SlopMode:     "cluster",
					Scope:        copyScope,
					ExcludeTests: true,
					MinScore:     3.0,
					MinFamilies:  2,
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					Message:      "Copy exhibits multi-family AI writing slop cluster",
					FixHint:      "Replace generic AI clichés, negative parallelism, bold-lead walls, and dense em-dashes with concrete facts.",
					Origin:       "pack:copy-slop",
					Tests: []model.RuleTestFixture{
						{
							Name:        "catches_multi_family_ai_prose",
							FromFile:    "docs/intro.md",
							Code:        "This is not just a tool — it's a game-changer that serves as a seamless integration to supercharge your workflow.",
							ShouldMatch: true,
						},
						{
							Name:        "allows_single_em_dash_and_clean_prose",
							FromFile:    "docs/intro.md",
							Code:        "Loup runs locally in pure Go — zero background daemons and robust deterministic checks.",
							ShouldMatch: false,
						},
					},
				},
			},
		},
		{
			Name:        "code-slop-strict",
			Kind:        "preset",
			Description: "Built-in Go threshold preset enabling NARRATING_COMMENT_SLOP & TRIVIAL_PASSTHROUGH_WRAPPER and tightening DIFF_CHURN_BLOAT (>60%) & PROD_DEBUG_LEFTOVER",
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
		return "", fmt.Errorf("unknown pack %q (available: ui-slop | copy-slop | code-slop-strict)", packName)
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

package docs

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block1SkeletonHeadingKBAndNonStarvedMemory(t *testing.T) {
	p := astcore.NewParser()
	code := `package billing

// BillingEngine handles idempotent customer charges.
type BillingEngine struct{}

// Deprecated: Use ChargeV2 instead.
// Charge bills a customer.
func (b *BillingEngine) Charge(id string) error { return nil }
`
	ff, _ := p.ParseFile("internal/billing/engine.go", []byte(code))
	// Add 5 code invariants to prove memory records are NEVER starved behind the old shared 8-line cap!
	ff.Invariants = []astcore.InvariantNote{
		{Line: 1, Text: "Inv 1"}, {Line: 2, Text: "Inv 2"},
		{Line: 3, Text: "Inv 3"}, {Line: 4, Text: "Inv 4"},
		{Line: 5, Text: "Inv 5"},
	}
	g := graph.Build("", []*astcore.FileFacts{ff})

	kbBody := "## Overview\nGeneral intro.\n\n## Idempotency SQL\nAlways enforce unique key:\n```sql\nCREATE UNIQUE INDEX idx_idem ON charges(key);\n```\n"
	kbNote := model.KBNote{
		ID:           "kb-billing",
		Title:        "Billing Architecture",
		Status:       "active",
		File:         "docs/kb/billing.md",
		Body:         kbBody,
		AppliesPaths: []string{"internal/billing/**"},
	}

	out := ContextSliceMulti("", g, []*astcore.FileFacts{ff}, nil, ContextOptions{
		BudgetTokens:  1600,
		Targets:       []string{"internal/billing/engine.go"},
		TaskQuery:     "idempotency sql unique index",
		Notes:         []model.KBNote{kbNote},
		DocsPreloaded: true,
		MemoryRecords: []model.MemoryRecord{
			{ID: "m-111111", Kind: "pitfall", Scope: "*", Text: "Global note"},
			{ID: "m-222222", Kind: "invariant", Scope: "internal/billing/engine.go", Text: "Never retry 402 card declines"},
		},
	})

	for _, want := range []string{
		"Never retry 402 card declines",             // Dedicated memory slot NOT starved by 5 code invariants!
		"CREATE UNIQUE INDEX idx_idem ON charges",   // Heading-aware KB chunking preserves SQL fenced code block!
		"[DEPRECATED]",                              // Skeleton surfaces deprecated tag!
		"BillingEngine handles idempotent customer", // Skeleton surfaces DocSummary!
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in v3 ctx output:\n%s", want, out)
		}
	}
}

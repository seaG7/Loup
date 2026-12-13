package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestRuleFixturesPolymorphic(t *testing.T) {
	specs := []model.RuleSpec{
		{
			ID:          "dag-layer4-isolation",
			Kind:        model.RuleBoundaryDeny,
			Scope:       []string{"internal/verify/**"},
			DenyTargets: []string{"internal/analytics/**"},
			Severity:    model.SevBlocker,
			Tests: []model.RuleTestFixture{
				{Name: "blocks_upward_import", FromFile: "internal/verify/check.go", Imports: []string{"internal/analytics/stats.go"}, ShouldMatch: true},
				{Name: "allows_layer3_import", FromFile: "internal/verify/check.go", Imports: []string{"internal/graph/graph.go"}, ShouldMatch: false},
			},
		},
		{
			ID:       "immutable-migrations",
			Kind:     model.RulePathGuard,
			Scope:    []string{"migrations/00*.sql"},
			Severity: model.SevBlocker,
			Tests: []model.RuleTestFixture{
				{Name: "blocks_old_migration", ChangedFiles: []string{"migrations/0001_init.sql"}, ShouldMatch: true},
				{Name: "allows_new_code", ChangedFiles: []string{"internal/model/model.go"}, ShouldMatch: false},
			},
		},
	}

	if errs := RunFixtures(specs); len(errs) != 0 {
		t.Fatalf("expected 0 fixture failures, got: %v", errs)
	}
}

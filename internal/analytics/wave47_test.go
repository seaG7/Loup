package analytics

import (
	"slices"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave47_C3_KillSwitch60dCmdUsage(t *testing.T) {
	now := time.Now().UTC()
	// History < 60d -> silent (no premature kill switch)
	shortEvents := []model.CommitRunEvent{
		{Timestamp: now.Add(-10 * 24 * time.Hour), Source: "check", Passed: true},
	}
	if got := computeUnusedCommands60d(shortEvents, now); len(got) != 0 {
		t.Fatalf("expected empty kill-switch for <60d history, got %v", got)
	}

	// History >= 60d -> flags commands with 0 invocations in last 60d while honoring `source: "cmd"`!
	longEvents := []model.CommitRunEvent{
		{Timestamp: now.Add(-75 * 24 * time.Hour), Source: "check", Passed: true},
		{Timestamp: now.Add(-5 * 24 * time.Hour), Source: "cmd", CmdClass: "map"},
		{Timestamp: now.Add(-2 * 24 * time.Hour), Source: "ctx", CmdClass: "ctx_diff"},
	}
	unused := computeUnusedCommands60d(longEvents, now)
	if slices.Contains(unused, "map") || slices.Contains(unused, "ctx") {
		t.Fatalf("used commands (map, ctx) must not appear in UnusedCommands60d: %v", unused)
	}
	if !slices.Contains(unused, "review") || !slices.Contains(unused, "kb") {
		t.Fatalf("expected unused review & kb flagged after 60d, got %v", unused)
	}
}

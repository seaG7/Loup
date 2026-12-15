package analytics

import (
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestSpec14C_BuildGainSummaryIncludesCtxAndMCPAndHookPercentiles(t *testing.T) {
	now := time.Now().UTC()
	events := []model.CommitRunEvent{
		{Timestamp: now, Source: "wrap", CmdClass: "go test", TokensSavedEst: 500, DigestRawLines: 200, DigestOutLines: 2},
		{Timestamp: now, Source: "ctx", CmdClass: "ctx", TokensSavedEst: 800, DigestRawLines: 150, DigestOutLines: 40},
		{Timestamp: now, Source: "mcp", CmdClass: "mcp_symbol_read", TokensSavedEst: 300, DigestRawLines: 100, DigestOutLines: 20},
		{Timestamp: now, Source: "hook", TokensInjectedEst: 100, HookDurationMs: 12},
		{Timestamp: now, Source: "hook", TokensInjectedEst: 50, HookDurationMs: 15},
		{Timestamp: now, Source: "hook", TokensInjectedEst: 50, HookDurationMs: 45},
	}
	sum := BuildGainSummary(events)
	if sum.TokensSaved != 1600 || sum.TokensInjected != 200 || sum.NetTokenDelta != 1400 {
		t.Fatalf("unexpected token balance: %+v", sum)
	}
	if sum.HookP50Ms != 15 || sum.HookP95Ms < 15 || sum.HookSamples != 3 {
		t.Fatalf("unexpected hook latency percentiles: %+v", sum)
	}
	if len(sum.ByClass) != 3 {
		t.Fatalf("expected 3 gain classes (ctx, go test, mcp_symbol_read), got %+v", sum.ByClass)
	}
}

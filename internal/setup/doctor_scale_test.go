package setup

import (
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestEvaluateLargeRepoScaleHints(t *testing.T) {
	cfg := config.Config{}

	// Below threshold -> zero noise
	if items := evaluateLargeRepoScaleHints(cfg, 4999, false, "windows"); len(items) != 0 {
		t.Fatalf("expected 0 items below threshold, got %+v", items)
	}

	// Large Windows repo with default StopTimeoutMs=0 (adaptive 1200/1800ms) -> only git_fsmonitor GAP (no false stop_timeout GAP!)
	items := evaluateLargeRepoScaleHints(cfg, 12000, false, "windows")
	if len(items) != 1 || items[0].Check != "git_fsmonitor" || items[0].Status != "GAP" {
		t.Fatalf("expected only git_fsmonitor GAP on default Windows config, got %+v", items)
	}

	// Large Windows repo with explicit too-low pin (250ms) -> BOTH git_fsmonitor and stop_timeout GAPs
	lowCfg := config.Config{}
	lowCfg.Hooks.StopTimeoutMs = 250
	lowItems := evaluateLargeRepoScaleHints(lowCfg, 12000, false, "windows")
	if len(lowItems) != 2 || lowItems[1].Check != "stop_timeout" || lowItems[1].Status != "GAP" {
		t.Fatalf("expected git_fsmonitor + stop_timeout GAP for low pin, got %+v", lowItems)
	}

	// Linux without fsmonitor -> 0 items (built-in fsmonitor--daemon is Windows/macOS only)
	if linuxOff := evaluateLargeRepoScaleHints(lowCfg, 12000, false, "linux"); len(linuxOff) != 0 {
		t.Fatalf("expected 0 items on Linux without fsmonitor, got %+v", linuxOff)
	}

	// Linux with custom fsmonitor enabled -> PASS
	linuxOn := evaluateLargeRepoScaleHints(cfg, 12000, true, "linux")
	if len(linuxOn) != 1 || linuxOn[0].Check != "git_fsmonitor" || linuxOn[0].Status != "PASS" {
		t.Fatalf("expected git_fsmonitor PASS on Linux when enabled, got %+v", linuxOn)
	}

	// macOS without fsmonitor -> GAP
	macOff := evaluateLargeRepoScaleHints(cfg, 12000, false, "darwin")
	if len(macOff) != 1 || macOff[0].Check != "git_fsmonitor" || macOff[0].Status != "GAP" {
		t.Fatalf("expected git_fsmonitor GAP on macOS, got %+v", macOff)
	}

	// Windows with explicit >= 1200ms + fsmonitor on -> only PASS
	okCfg := config.Config{}
	okCfg.Hooks.StopTimeoutMs = 1200
	winOK := evaluateLargeRepoScaleHints(okCfg, 12000, true, "windows")
	if len(winOK) != 1 || winOK[0].Check != "git_fsmonitor" || winOK[0].Status != "PASS" {
		t.Fatalf("expected only git_fsmonitor PASS when stop_timeout_ms >= 1200, got %+v", winOK)
	}
}

package digest

import (
	"strings"
	"testing"
)

func TestWave39GitHubLogFetchSecurityGuards(t *testing.T) {
	for _, bad := range []string{"../..", "org/..", "./repo", "../repo", "org/repo/extra", "-flag/repo", "org/repo?x=1"} {
		if isValidOwnerRepo(bad) {
			t.Errorf("isValidOwnerRepo(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"seaG7/Loup", "my-org/my_repo.v2", "a/b"} {
		if !isValidOwnerRepo(good) {
			t.Errorf("isValidOwnerRepo(%q) = false, want true", good)
		}
	}
	for _, badTok := range []string{"abc\"def", "abc\\def", "abc def", "abc\ndef", "abc\rdef", "abc\x00def", "abc\tdef"} {
		if isValidGitHubToken(badTok) {
			t.Errorf("isValidGitHubToken(%q) = true, want false", badTok)
		}
	}
	if !isValidGitHubToken("ghp_" + "AbCdEf1234567890") {
		t.Errorf("expected valid ASCII token to pass")
	}

	// GHES: when GH_HOST is set to a custom enterprise host and `gh` is absent, must refuse curl api.github.com!
	t.Setenv("GH_HOST", "github.corp.internal")
	_, err := fetchGitHubAPIBody(t.Context(), "", "curl", "repos/a/b/actions/runs/1/jobs", "tok123", 1024)
	if err == nil || !strings.Contains(err.Error(), "api.github.com") {
		t.Fatalf("expected GHES guard error refusing api.github.com fallback, got %v", err)
	}
}

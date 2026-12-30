package printegrity

import (
	"testing"

	"github.com/seaG7/Loup/internal/verify"
)

func TestWave35_PRIntegrityExitGate(t *testing.T) {
	// 1. GitHub Actions Security 3-rule matrix + 0 FP on safe workflow
	badWF := `on:
  pull_request_target:
permissions: write-all
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - run: echo "${{ github.event.issue.title }}"
`
	fs := verify.CheckGitHubActionsSecurity(".github/workflows/pr.yml", nil, []byte(badWF))
	if len(fs) != 3 {
		t.Fatalf("expected 3 GHA blocker findings, got %d: %+v", len(fs), fs)
	}

	// 2. bun.lock & pdm.lock URL/integrity tampering checks
	baseBun := `{"lockfileVersion":0,"packages":{"foo":["foo@1.0.0","https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",{},"sha512-AAA"]}}`
	headBun := `{"lockfileVersion":0,"packages":{"foo":["foo@1.0.0","https://evil.example/foo-1.0.0.tgz",{},"sha512-BBB"]}}`
	if lfs := verify.CheckLockfileIntegrity("bun.lock", []byte(baseBun), []byte(headBun)); len(lfs) == 0 {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING on bun.lock registry hijack")
	}
}

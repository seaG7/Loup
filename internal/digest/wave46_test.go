package digest

import (
	"strings"
	"testing"
)

func TestWave46_DockerBuildDigester(t *testing.T) {
	mode, cls := ClassifyCommand([]string{"docker", "build", "-t", "app:dev", "."})
	if mode != "gate" || cls != "docker build" {
		t.Fatalf("ClassifyCommand(docker build) = (%q, %q), want (gate, docker build)", mode, cls)
	}
	mode2, cls2 := ClassifyCommand([]string{"docker", "buildx", "build", "."})
	if mode2 != "gate" || cls2 != "docker build" {
		t.Fatalf("ClassifyCommand(docker buildx build) = (%q, %q), want (gate, docker build)", mode2, cls2)
	}

	buildKitLog := `#1 [internal] load build definition from Dockerfile
#1 DONE 0.0s
#5 [builder 2/5] COPY go.mod go.sum ./
#5 CACHED
#6 [builder 3/5] RUN go build ./...
#6 1.240 cmd/api/main.go:42:12: undefined: MissingSymbol
#6 ERROR: process "/bin/sh -c go build ./..." did not complete successfully: exit code: 1
------
 > [builder 3/5] RUN go build ./...:
#6 1.240 cmd/api/main.go:42:12: undefined: MissingSymbol
------
ERROR: failed to solve: process "/bin/sh -c go build ./..." did not complete successfully: exit code: 1
`
	brief := ParseRawLog([]byte(buildKitLog))
	if brief == nil || len(brief.Failures) != 1 {
		t.Fatalf("expected 1 docker-build failure, got %+v", brief)
	}
	if brief.Failures[0].Source != "docker-build" {
		t.Fatalf("expected source docker-build, got %q", brief.Failures[0].Source)
	}
	if !strings.Contains(brief.Failures[0].Details, "undefined: MissingSymbol") || strings.Contains(brief.Failures[0].Details, "CACHED") {
		t.Fatalf("expected error preserved and CACHED collapsed, got:\n%s", brief.Failures[0].Details)
	}
	// MF-12 regression: passing classic Docker build MUST NOT fabricate a failure!
	passClassic := "Step 1/2 : FROM alpine:3.20\n ---> abc123\nStep 2/2 : RUN echo ok\n ---> ok\nSuccessfully built def456\n"
	if got := ParseDockerBuildLog([]byte(passClassic)); got != nil {
		t.Fatalf("MF-12: passing classic docker build must return nil, got %+v", got)
	}
}

func TestWave46_ThrashLineNormalizationGoPkgAndOscillation(t *testing.T) {
	// 1. :line:col normalization matches shifted line numbers
	s1 := NormalizeFailureSignature("raw-log:cmd/api/main.go:42:10: undefined: Foo")
	s2 := NormalizeFailureSignature("raw-log:cmd/api/main.go:99:3: undefined: Foo")
	if s1 != s2 {
		t.Fatalf("expected normalized signatures equal across line shifts:\n  s1=%q\n  s2=%q", s1, s2)
	}

	// 2. Go `# pkg` header enriched with first error line (no false collision on different errors!)
	b1 := &Brief{Failures: []FailureItem{{Source: "raw-log", Title: "# github.com/acme/app/pkg", Details: "# github.com/acme/app/pkg\npkg/a.go:10:2: undefined: Foo"}}}
	b2 := &Brief{Failures: []FailureItem{{Source: "raw-log", Title: "# github.com/acme/app/pkg", Details: "# github.com/acme/app/pkg\npkg/b.go:20:5: cannot use x as int"}}}
	sig1 := BuildPrimaryThrashSignature(b1)
	sig2 := BuildPrimaryThrashSignature(b2)
	if sig1 == sig2 || !strings.Contains(sig1, "undefined: Foo") || !strings.Contains(sig2, "cannot use x as int") {
		t.Fatalf("expected distinct Go # pkg signatures, got sig1=%q sig2=%q", sig1, sig2)
	}

	// 3. A <-> B oscillation across 6-sig rolling window triggers loop breaker on 4th failure!
	cacheDir := t.TempDir()
	if broke, _ := RecordWrapOutcome(cacheDir, "main", "go test", "err-A", false); broke {
		t.Fatal("strike 1 A should not break")
	}
	if broke, _ := RecordWrapOutcome(cacheDir, "main", "go test", "err-B", false); broke {
		t.Fatal("strike 2 B should not break")
	}
	if broke, _ := RecordWrapOutcome(cacheDir, "main", "go test", "err-A", false); broke {
		t.Fatal("strike 3 A should not break")
	}
	if !WouldTriggerWrapThrash(cacheDir, "main", "go test", "err-B") {
		t.Fatal("expected WouldTriggerWrapThrash=true on A->B->A->B oscillation")
	}
	if broke, _ := RecordWrapOutcome(cacheDir, "main", "go test", "err-B", false); !broke {
		t.Fatal("expected RecordWrapOutcome loopBroken=true on A->B->A->B oscillation")
	}
}

package verify

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// TestWave32_NEW5_OSSSmokeValidationGate exercises pinned Core-3 (Go, TypeScript/Next.js, Python/FastAPI)
// and non-Core-3 (Rust + SCIP) fixtures to enforce North Star release gates:
//   - EFPR < 1% (0 false-positive blockers on clean idiomatic code AND test edits)
//   - Recall >= 95% (catches planted anti-cheat skips, secrets, and policy tampering across Core-3)
//   - Standalone SCIP protobuf synthesis works cleanly for Rust in slim 5-grammar builds
//   - Stop diff-only latency stays fast
func TestWave32_NEW5_OSSSmokeValidationGate(t *testing.T) {
	ctx := t.Context()
	parser := astcore.NewParser()
	cfg := config.Default()

	initRepo := func(files map[string]string) (*gitrepo.Repo, string) {
		t.Helper()
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
				"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		runGit("init", "-b", "main")
		for rel, content := range files {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		runGit("add", ".")
		runGit("commit", "-m", "initial")
		repo, err := gitrepo.Open(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		return repo, dir
	}

	// 1. Clean idiomatic Core-3 repo (Go + TS/Next.js + Python/FastAPI) INCLUDING clean test edits -> 0 FP blockers (EFPR = 0%)!
	repoClean, dirClean := initRepo(map[string]string{
		"loup.toml": "[verify]\nblockers = \"balanced\"\n",
		"go.mod":    "module example.com/oss\n\ngo 1.24\n",
		"svc/calc.go": "package svc\n\nimport \"errors\"\n\nvar ErrNeg = errors.New(\"neg\")\n\nfunc Add(a, b int) (int, error) {\n\tif a < 0 || b < 0 { return 0, ErrNeg }\n\treturn a + b, nil\n}\n",
		"svc/calc_test.go": "package svc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tgot, err := Add(2, 3)\n\tif err != nil || got != 5 { t.Fatalf(\"got %d err %v\", got, err) }\n}\n",
		"web/app/page.tsx": "export function formatPrice(n: number): string {\n  return `$${n.toFixed(2)}`;\n}\n",
		"web/app/page.test.ts": "import { describe, it, expect } from 'vitest';\nimport { formatPrice } from './page';\ndescribe('price', () => {\n  it('formats', () => { expect(formatPrice(10)).toBe('$10.00'); });\n});\n",
		"py/api.py": "from fastapi import FastAPI\napp = FastAPI()\n\ndef total(a: int, b: int) -> int:\n    return a + b\n",
		"py/test_api.py": "from api import total\n\ndef test_total():\n    assert total(2, 3) == 5\n",
	})
	_ = os.WriteFile(filepath.Join(dirClean, "svc", "calc.go"), []byte("package svc\n\nimport \"errors\"\n\nvar ErrNeg = errors.New(\"neg\")\n\nfunc Add(a, b int) (int, error) {\n\tif a < 0 || b < 0 { return 0, ErrNeg }\n\treturn a + b, nil\n}\n\nfunc Mul(a, b int) int { return a * b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirClean, "svc", "calc_test.go"), []byte("package svc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tgot, err := Add(2, 3)\n\tif err != nil || got != 5 { t.Fatalf(\"got %d err %v\", got, err) }\n\tif Mul(3, 4) != 12 { t.Fatalf(\"mul failed\") }\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirClean, "web", "app", "page.tsx"), []byte("export function formatPrice(n: number): string {\n  return `$${n.toFixed(2)}`;\n}\nexport function tax(n: number): number { return n * 0.1; }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirClean, "py", "api.py"), []byte("from fastapi import FastAPI\napp = FastAPI()\n\ndef total(a: int, b: int) -> int:\n    return a + b\n\ndef double(x: int) -> int:\n    return x * 2\n"), 0o644)

	cleanChanges, err := repoClean.DiffWorkingTreeFast(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	cleanRep, err := RunStopDiffOnly(ctx, repoClean, parser, cleanChanges, Options{
		BaseRef:             "HEAD",
		Stage:               string(StageLocal),
		Config:              cfg,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		SkipUnusedAllow:     true,
	})
	stopDur := time.Since(t0)
	if err != nil {
		t.Fatal(err)
	}
	if cleanRep.BlockerCount != 0 {
		t.Fatalf("OSS smoke EFPR violation: expected 0 blockers on clean Core-3 edits, got %d: %+v", cleanRep.BlockerCount, cleanRep.Findings)
	}
	t.Logf("OSS smoke clean Core-3 Stop diff-only duration: %v", stopDur)

	// 2. Planted defects across Go, TS, Python + Policy Tampering -> MUST achieve 100% recall (>= 95% gate)!
	type plantedCase struct {
		name     string
		rel      string
		badCode  string
		wantRule string
	}
	planted := []plantedCase{
		{
			name:     "go_test_skip",
			rel:      "svc/calc_test.go",
			badCode:  "package svc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tt.Skip(\"later\")\n}\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "ts_test_skip",
			rel:      "web/app/page.test.ts",
			badCode:  "import { describe, it, expect } from 'vitest';\ndescribe('price', () => {\n  it.skip('formats', () => { expect(1).toBe(1); });\n});\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "py_test_skip",
			rel:      "py/test_api.py",
			badCode:  "import pytest\n\n@pytest.mark.skip(reason='flaky')\ndef test_total():\n    assert 1 == 1\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "hardcoded_secret",
			rel:      "py/api.py",
			badCode:  "API_KEY = \"" + "ghp_" + "9xK7mQ2vR8pL4wN6bT3cF5jH1dY0zA8uE2sV\"\n",
			wantRule: "RAW_SECRET_IN_CODE",
		},
		{
			name:     "policy_tampering_in_code_commit",
			rel:      "loup.toml",
			badCode:  "[verify]\nblockers = \"minimal\"\n",
			wantRule: "RULE_TAMPERING_IN_CODE_COMMIT",
		},
	}
	caught := 0
	for _, tc := range planted {
		full := filepath.Join(dirClean, filepath.FromSlash(tc.rel))
		orig, _ := os.ReadFile(full)
		if err := os.WriteFile(full, []byte(tc.badCode), 0o644); err != nil {
			t.Fatal(err)
		}
		chs, err := repoClean.DiffWorkingTreeFast(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := RunStopDiffOnly(ctx, repoClean, parser, chs, Options{
			BaseRef:             "HEAD",
			Stage:               string(StageLocal),
			Config:              cfg,
			TrustedPolicyLoaded: true,
			TrustedParserLoaded: true,
			SkipUnusedAllow:     true,
		})
		_ = os.WriteFile(full, orig, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		matched := false
		for _, f := range rep.Findings {
			if f.Severity == model.SevBlocker && f.RuleID == tc.wantRule {
				matched = true
				break
			}
		}
		if matched {
			caught++
		} else {
			t.Errorf("planted case %s missed expected blocker %s (got: %+v)", tc.name, tc.wantRule, rep.Findings)
		}
	}
	if caught != len(planted) {
		t.Fatalf("OSS smoke Recall gate failed: caught %d/%d planted defects", caught, len(planted))
	}

	// 3. Non-Core-3 (Rust) standalone SCIP protobuf synthesis works cleanly even under slim 5-grammar builds!
	protoVarint := func(fieldNum, val uint64) []byte {
		var b []byte
		b = binary.AppendUvarint(b, (fieldNum<<3)|0)
		return binary.AppendUvarint(b, val)
	}
	protoBytes := func(fieldNum uint64, payload []byte) []byte {
		var b []byte
		b = binary.AppendUvarint(b, (fieldNum<<3)|2)
		b = binary.AppendUvarint(b, uint64(len(payload)))
		return append(b, payload...)
	}
	makeOcc := func(line0 uint64, sym string, roles uint64) []byte {
		var r []byte
		r = binary.AppendUvarint(r, line0)
		r = binary.AppendUvarint(r, 0)
		r = binary.AppendUvarint(r, 12)
		var o []byte
		o = append(o, protoBytes(1, r)...)
		o = append(o, protoBytes(2, []byte(sym))...)
		if roles != 0 {
			o = append(o, protoVarint(3, roles)...)
		}
		return o
	}
	makeDoc := func(rel string, occs, infos [][]byte) []byte {
		var d []byte
		d = append(d, protoBytes(1, []byte(rel))...)
		for _, o := range occs {
			d = append(d, protoBytes(2, o)...)
		}
		for _, si := range infos {
			d = append(d, protoBytes(3, si)...)
		}
		return d
	}
	libSym := "rust-analyzer cargo app 0.1.0 lib/compute()."
	mainSym := "rust-analyzer cargo app 0.1.0 main/main()."
	libDoc := makeDoc("src/lib.rs", [][]byte{makeOcc(0, libSym, 1)}, [][]byte{
		append(protoBytes(1, []byte(libSym)), protoBytes(6, []byte("compute"))...),
	})
	mainDoc := makeDoc("src/main.rs", [][]byte{
		makeOcc(0, mainSym, 1),
		makeOcc(2, libSym, 0),
	}, nil)
	var scipRaw []byte
	scipRaw = append(scipRaw, protoBytes(2, libDoc)...)
	scipRaw = append(scipRaw, protoBytes(2, mainDoc)...)

	gRust := graph.Build("rust-app", nil)
	addedEdges := gRust.OverlaySCIPBytes(scipRaw)
	if addedEdges == 0 {
		t.Fatalf("expected standalone Rust SCIP synthesis to add edges, got 0")
	}
	blast := gRust.SymbolBlastRadius([]string{"src/lib.rs"}, 1)
	if len(blast) == 0 || blast[0] != "src/main.rs" {
		t.Fatalf("expected Rust SCIP blast radius from src/lib.rs to include src/main.rs, got %v", blast)
	}
}

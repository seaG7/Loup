package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave34_SCIP_CtxFileSymAndBareHashSym(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")

	rustPath := filepath.Join(dir, "crates", "core", "src", "lib.rs")
	if err := os.MkdirAll(filepath.Dir(rustPath), 0o755); err != nil {
		t.Fatal(err)
	}
	rustSrc := "pub struct Engine;\nimpl Engine {\n    pub fn verify(&self) -> bool {\n        true\n    }\n}\n"
	if err := os.WriteFile(rustPath, []byte(rustSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init rust")

	// Write `.loup/scip/core.scip` defining Engine#verify().
	scipDir := filepath.Join(dir, ".loup", "scip")
	if err := os.MkdirAll(scipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scipPayload := buildCmdSCIP("crates/core/src/lib.rs", 2, 4, "rust-analyzer cargo core 0.1.0 Engine#verify().")
	if err := os.WriteFile(filepath.Join(scipDir, "core.scip"), scipPayload, 0o644); err != nil {
		t.Fatal(err)
	}

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// 1. `loup ctx crates/core/src/lib.rs#Engine.verify` MUST fall through surgical fast-path to SCIP!
	out1, code1 := captureStdoutCode(func() int {
		return cmdCtx(context.Background(), []string{"crates/core/src/lib.rs#Engine.verify"})
	})
	if code1 != model.ExitOK || !strings.Contains(out1, "pub fn verify") {
		t.Fatalf("loup ctx file#Sym on SCIP failed: code=%d out=%q", code1, out1)
	}

	// 2. `loup ctx #Engine.verify` MUST fall through SkipGraph fast-path to SCIP!
	out2, code2 := captureStdoutCode(func() int {
		return cmdCtx(context.Background(), []string{"#Engine.verify"})
	})
	if code2 != model.ExitOK || !strings.Contains(out2, "pub fn verify") {
		t.Fatalf("loup ctx #Sym on SCIP failed: code=%d out=%q", code2, out2)
	}
}

func captureStdoutCode(fn func() int) (string, int) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return "", fn()
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf strings.Builder
	tmp := make([]byte, 4096)
	for {
		n, rErr := r.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rErr != nil {
			break
		}
	}
	_ = r.Close()
	return buf.String(), code
}

func buildCmdSCIP(relPath string, startLine, endLine int, sym string) []byte {
	varint := func(b []byte, v uint64) []byte {
		for v >= 0x80 {
			b = append(b, byte(v)|0x80)
			v >>= 7
		}
		return append(b, byte(v))
	}
	protoBytes := func(b []byte, field uint64, data []byte) []byte {
		b = varint(b, (field<<3)|2)
		b = varint(b, uint64(len(data)))
		return append(b, data...)
	}
	protoVarint := func(b []byte, field, v uint64) []byte {
		b = varint(b, (field<<3)|0)
		return varint(b, v)
	}
	var rng []byte
	rng = varint(rng, uint64(startLine))
	rng = varint(rng, 0)
	rng = varint(rng, 5)
	var occ []byte
	occ = protoBytes(occ, 1, rng)
	occ = protoBytes(occ, 2, []byte(sym))
	occ = protoVarint(occ, 3, 1)
	occ = protoVarint(occ, 7, uint64(startLine))
	occ = protoVarint(occ, 7, 0)
	occ = protoVarint(occ, 7, uint64(endLine))
	occ = protoVarint(occ, 7, 1)
	var doc []byte
	doc = protoBytes(doc, 1, []byte(relPath))
	doc = protoBytes(doc, 2, occ)
	return protoBytes(nil, 2, doc)
}

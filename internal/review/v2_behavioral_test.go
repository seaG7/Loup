package review

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestV2BehavioralDeltasAndSingleMermaidFence(t *testing.T) {
	baseCode := []byte(`package client

import "time"

const defaultTimeout = 5 * time.Second

func Fetch() error {
	if err := step1(); err != nil {
		return err
	}
	if err := step2(); err != nil {
		return err
	}
	return nil
}
`)
	headCode := []byte(`package client

import "time"

const defaultTimeout = 30 * time.Second

func Fetch() error {
	_ = step1()
	if err := step2(); err != nil {
		return err
	}
	return nil
}
`)
	p := astcore.NewParser()
	bf, _ := p.ParseFile("internal/client/fetch.go", baseCode)
	hf, _ := p.ParseFile("internal/client/fetch.go", headCode)

	pkt := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/client/fetch.go", Kind: gitrepo.ChangeModified}},
		map[string]*astcore.FileFacts{"internal/client/fetch.go": bf},
		map[string]*astcore.FileFacts{"internal/client/fetch.go": hf},
		nil,
		nil,
		BuildOptions{
			DiffMermaid:   "```mermaid\nflowchart TD\n  A --> B\n```",
			BaseRawByPath: map[string][]byte{"internal/client/fetch.go": baseCode},
			HeadRawByPath: map[string][]byte{"internal/client/fetch.go": headCode},
		},
	)

	if len(pkt.BehavioralDeltas) < 2 {
		t.Fatalf("expected >=2 behavioral deltas (risk_param + error_checks_decreased), got: %+v", pkt.BehavioralDeltas)
	}
	text := pkt.FormatText()
	if !strings.Contains(text, "[Behavioral Deltas]") || !strings.Contains(text, "defaultTimeout") || !strings.Contains(text, "error checks decreased (2 -> 1)") {
		t.Fatalf("expected behavioral deltas in FormatText, got:\n%s", text)
	}

	md := pkt.FormatMarkdown()
	if strings.Contains(md, "```mermaid\n```mermaid") {
		t.Fatalf("double-fenced mermaid regression detected:\n%s", md)
	}
	if !strings.Contains(md, "```mermaid\nflowchart TD\n  A --> B\n```") {
		t.Fatalf("expected single clean mermaid fence in FormatMarkdown:\n%s", md)
	}
}

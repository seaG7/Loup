package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave42_B1_VueDefaultImportTracksCallers(t *testing.T) {
	p := astcore.NewParser()
	cardFF, err := p.ParseFile("src/components/UserCard.vue", []byte(`<template><div>card</div></template>
<script setup lang="ts">
const ready = true
</script>
`))
	if err != nil {
		t.Fatalf("parse vue: %v", err)
	}
	pageFF, err := p.ParseFile("src/pages/Home.vue", []byte(`<template><UserCard /></template>
<script setup lang="ts">
import UserCard from '../components/UserCard.vue'
</script>
`))
	if err != nil {
		t.Fatalf("parse page: %v", err)
	}
	g := Build("", []*astcore.FileFacts{cardFF, pageFF})
	callers := g.CallersOfSymbol("src/components/UserCard.vue", "UserCard")
	if len(callers) == 0 {
		t.Fatalf("expected Home.vue caller on synthetic UserCard component, got 0 callers")
	}
}

func TestWave42_B2_GoEmbeddedInterfaceMethodPromotion(t *testing.T) {
	p := astcore.NewParser()
	ifaceFF, err := p.ParseFile("pkg/store/iface.go", []byte(`package store

type Reader interface {
	ReadItem(id string) string
}

type FullStore interface {
	Reader
	WriteItem(id string, v string)
}
`))
	if err != nil {
		t.Fatalf("parse iface: %v", err)
	}
	callerFF, err := p.ParseFile("pkg/app/use.go", []byte(`package app

import "example.com/repo/pkg/store"

func Load(fs store.FullStore) string {
	return fs.ReadItem("1")
}
`))
	if err != nil {
		t.Fatalf("parse caller: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module example.com/repo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	g := Build(tmpDir, []*astcore.FileFacts{ifaceFF, callerFF})
	callers := g.CallersOfSymbol("pkg/store/iface.go", "Reader.ReadItem")
	if len(callers) == 0 {
		t.Fatalf("expected embedded interface ReadItem call via FullStore to resolve to Reader.ReadItem")
	}
}

func TestWave42_B4_GoExplicitVarCheckPropagatesCallersWithoutStructLeak(t *testing.T) {
	p := astcore.NewParser()
	// Single common method `ServeHTTP` is skipped by structural matcher (isCommonGoSingleMethod),
	// so ONLY explicit `var _ Handler = (*MyHandler)(nil)` should propagate callers to MyHandler.ServeHTTP!
	srcFF, err := p.ParseFile("pkg/web/handler.go", []byte(`package web

type Handler interface {
	ServeHTTP(req string)
}

var _ Handler = (*MyHandler)(nil)

type MyHandler struct{}

func (h *MyHandler) ServeHTTP(req string) {}

type BaseWorker struct{}

func (b *BaseWorker) RunJob(id string) {}

type ChildWorker struct {
	BaseWorker
}

func (c *ChildWorker) RunJob(id string) {}

func Dispatch(h Handler, b *BaseWorker) {
	h.ServeHTTP("/ok")
	b.RunJob("job-1")
}
`))
	if err != nil {
		t.Fatalf("parse go: %v", err)
	}
	g := Build("", []*astcore.FileFacts{srcFF})

	handlerCallers := g.CallersOfSymbol("pkg/web/handler.go", "MyHandler.ServeHTTP")
	foundDispatch := false
	for _, c := range handlerCallers {
		if c.CallerSym == "Dispatch" {
			foundDispatch = true
			break
		}
	}
	if !foundDispatch {
		t.Fatalf("expected Dispatch caller propagated to MyHandler.ServeHTTP via var _ Handler = (*MyHandler)(nil), got %+v", handlerCallers)
	}

	// Struct embedding must NOT falsely propagate BaseWorker.RunJob callers to ChildWorker.RunJob!
	childCallers := g.CallersOfSymbol("pkg/web/handler.go", "ChildWorker.RunJob")
	for _, c := range childCallers {
		if c.CallerSym == "Dispatch" {
			t.Fatalf("struct embedding must NOT propagate BaseWorker.RunJob caller to ChildWorker.RunJob: %+v", childCallers)
		}
	}
}

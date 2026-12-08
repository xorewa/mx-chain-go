package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDeclarationsUsesPhysicalCoordinatesAndReceiverIdentity(t *testing.T) {
	root := t.TempDir()
	raw := "package p\ntype A int\ntype B int\n//line alternate.go:100\nfunc (a *A) F() int { return 1 }\nfunc (b B) F() int { return 2 }\n"
	if err := os.WriteFile(filepath.Join(root, "p.go"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := declarations(root, []string{"p.go"})
	if err != nil {
		t.Fatal(err)
	}
	want := []declaration{{"F", "*A", [4]int{5, 1, 5, 33}}, {"F", "B", [4]int{6, 1, 6, 32}}}
	if !reflect.DeepEqual(got["p.go"], want) {
		t.Fatalf("physical declarations: got %#v, want %#v", got["p.go"], want)
	}
	if _, err := declarations(root, []string{"../p.go"}); err == nil {
		t.Fatal("outside source accepted")
	}
}

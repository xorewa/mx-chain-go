package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExactDefiningDeclaration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "selected.go")
	body := `package fixture
type Shared struct{}
type Selected struct{}
var selectedData int
func (s *Shared) SelectedMethod() { var ordinaryName int; _ = ordinaryName }
func ordinaryWord() {}
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	idx, err := newIndex([]source{{path, "example.org/fixture", "example.org/fixture/selected.go", false}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		symbol string
		line   int
	}{
		{"example.org/fixture.(*Shared).SelectedMethod", 5},
		{"example.org/fixture.(*Shared).SelectedMethod.func1.1", 5},
		{"example.org/fixture.(*Shared).SelectedMethod.jump42", 5},
		{"example.org/fixture.(*Shared).SelectedMethod.func1.jump17", 5},
		{"example.org/fixture.selectedData", 4},
		{"example.org/fixture.ordinaryWord", 6},
	} {
		a, ok := idx.declaration(tc.symbol)
		if !ok || a.File != "example.org/fixture/selected.go" || a.Line != tc.line {
			t.Fatalf("%s: got %+v, %v", tc.symbol, a, ok)
		}
	}
	// The receiver is defined in the selected file, but the other method is
	// not. Neither a shared receiver, local variable nor compiler suffix
	// constitutes source ownership for that method.
	for _, symbol := range []string{
		"example.org/fixture.(*Shared).OrdinaryMethod",
		"example.org/fixture.(*Shared).OrdinaryMethod.func1",
		"example.org/fixture.(*Shared).OrdinaryMethod.jump42",
		"example.org/fixture.(*Shared).SelectedMethod.jumpinvalid",
		"example.org/fixture.ordinaryName",
		"example.org/fixture2.ordinaryWord",
		"example.org/fixture.(*Other).SelectedMethod",
	} {
		if a, ok := idx.declaration(symbol); ok {
			t.Fatalf("unrelated declaration %s attributed to %+v", symbol, a)
		}
	}
	for _, symbol := range []string{
		"type:.eq.example.org/fixture.Selected",
		"type:.eq.struct { X example.org/fixture.Selected }",
		"go:itab.*example.org/fixture.Selected,example.org/other.Reader",
	} {
		a, ok := idx.generatedType(symbol)
		if !ok || a.Line != 3 {
			t.Fatalf("generated type %s: %+v, %v", symbol, a, ok)
		}
	}
	for _, symbol := range []string{
		"type:.eq.example.org/fixture.SelectedOther",
		"example.org/fixture.(*Shared).OrdinaryMethod",
		"go:itab.*example.org/fixture.Other,example.org/other.Selected",
	} {
		if a, ok := idx.generatedType(symbol); ok {
			t.Fatalf("unrelated type %s attributed to %+v", symbol, a)
		}
	}
}

func TestCompilerDataOnlyInFullySelectedPackage(t *testing.T) {
	idx := &index{wholePackages: map[string]bool{"example.org/qualification": true}}
	if a, ok := idx.packageArtifact("example.org/qualification..typeAssert.0"); !ok || a.File != "example.org/qualification" || a.Line != 0 {
		t.Fatalf("compiler data attribution: %+v %v", a, ok)
	}
	if a, ok := idx.packageArtifact("example.org/native..typeAssert.0"); ok {
		t.Fatalf("mixed native package compiler data incorrectly attributed: %+v", a)
	}
}

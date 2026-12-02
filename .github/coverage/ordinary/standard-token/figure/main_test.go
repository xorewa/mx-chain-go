package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMeasureExactThresholdAndPackageTotals(t *testing.T) {
	root := t.TempDir()
	source := "package p\nfunc exact() {\n}\nfunc rounded() {\n}\nfunc zero() {\n}\n"
	if err := os.WriteFile(filepath.Join(root, "p.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "profile")
	// exact=90%, rounded=89.99%, zero=0%; unrelated package ignored.
	raw := "mode: atomic\nexample/p/p.go:2.1,2.4 9 1\nexample/p/p.go:2.4,3.1 1 0\n" +
		"example/p/p.go:4.1,4.4 8999 1\nexample/p/p.go:4.4,5.1 1001 0\n" +
		"example/p/p.go:6.1,7.1 2 0\nother/p.go:1.1,1.2 20 1\n"
	if err := os.WriteFile(profile, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := measure([]string{profile}, root, "example/p", []string{"example/p"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Covered != 9008 || got[0].Total != 10012 ||
		len(got[0].Files) != 1 || got[0].Files[0].File != "p.go" ||
		got[0].Files[0].Covered != 9008 || got[0].Files[0].Total != 10012 ||
		len(got[0].Below90) != 2 || got[0].Below90[0].Name != "rounded" ||
		got[0].Below90[0].Covered != 8999 || got[0].Below90[0].Total != 10000 ||
		got[0].Below90[1].Name != "zero" {
		t.Fatalf("unexpected measurement: %+v", got)
	}
	if _, err := measure([]string{profile}, root, "example/p", []string{"example/p/missing"}); err == nil {
		t.Fatal("missing package was accepted")
	}
	if _, err := measure([]string{profile, profile}, root, "example/p", []string{"example/p"}); err == nil {
		t.Fatal("duplicate profile files were accepted")
	}
}

// Every file remains visible in whole-package reporting; the owner scope
// is applied to the file census, not by changing Go instrumentation.
func TestMeasureRetainsEachFileIncludingGenerated(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ordinary.go", "generated.pb.go"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("package p\nfunc f() {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile := filepath.Join(root, "profile")
	if err := os.WriteFile(profile, []byte("mode: atomic\nexample/p/ordinary.go:2.1,2.10 3 0\nexample/p/generated.pb.go:2.1,2.10 7 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := measure([]string{profile}, root, "example/p", []string{"example/p"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Covered != 7 || got[0].Total != 10 || len(got[0].Files) != 2 || len(got[0].Below90) != 1 {
		t.Fatalf("unexpected result: %+v", got)
	}
	files := map[string]counts{}
	for _, f := range got[0].Files {
		files[f.File] = f.counts
	}
	if files["ordinary.go"] != (counts{Total: 3}) || files["generated.pb.go"] != (counts{Covered: 7, Total: 7}) {
		t.Fatalf("incorrect per-file totals: %+v", files)
	}
}

package reconciliation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func fixtureArtifact(files fstest.MapFS, name string, b []byte) Artifact {
	files[name] = &fstest.MapFile{Data: b}
	return Artifact{name, digest(b)}
}
func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func fixture(t *testing.T) (Inventory, Input, fstest.MapFS) {
	t.Helper()
	files := fstest.MapFS{}
	source := fixtureArtifact(files, "source", []byte("synthetic source"))
	model := fixtureArtifact(files, "model", []byte("synthetic expected accounting"))
	review := fixtureArtifact(files, "review", []byte("synthetic review"))
	preimage := fixtureArtifact(files, "preimage", []byte("synthetic preimage evidence"))
	ruling := fixtureArtifact(files, "ruling", []byte("synthetic ruling"))
	evidence := fixtureArtifact(files, "result", []byte("synthetic result"))
	inv := Inventory{Schema: "sp274-inventory-v1", BaseNode: strings.Repeat("a", 40), Sources: []Artifact{source},
		Groups: []Group{{ID: "G", Category: "prototype", Slots: []string{"S1", "S2"}, Owners: []string{"test-owner"}}},
		Slots: []Slot{{ID: "S1", CatalogueID: "fixture-a", SourceLine: 1, SourceEnd: 1, SourceSHA256: source.SHA256, Kind: "native", Groups: []string{"G"}},
			{ID: "S2", CatalogueID: "fixture-b", SourceLine: 2, SourceEnd: 3, SourceSHA256: source.SHA256, Kind: "documentary", Groups: []string{"G"}}},
		Scope: "test-only supplier; no actual qualification"}
	lock := Lock{Node: inv.BaseNode, Components: map[string]string{}}
	for _, f := range lockFields {
		lock.Components[f] = digest([]byte(f))
	}
	lock.Components["inventory"] = digest(encode(t, inv))
	in := Input{ExpectedLock: lock}
	for i, s := range inv.Slots {
		kind := "native_localnet"
		var deps []string
		if i == 1 {
			kind = "documentary"
			deps = []string{"S1"}
		}
		cases := []string{s.ID + "-receipt"}
		planBody := PlanBody{Owner: "fixture-owner", Slot: s.ID, Kind: kind, Cases: cases, DependsOn: deps, ModelSHA256: model.SHA256}
		planRef := fixtureArtifact(files, "plan-"+s.ID, encode(t, planBody))
		in.Plans = append(in.Plans, Plan{Owner: "fixture-owner", Slot: s.ID, Kind: kind, Cases: cases, DependsOn: deps, PlanArtifact: planRef, ModelArtifact: model, ScopeReview: review})
		disposition := "PASS"
		if i == 1 {
			disposition = "DISPOSITION_RECORDED"
		}
		in.Receipts = append(in.Receipts, Receipt{Slot: s.ID, Supplier: "test_fixture", Kind: kind, Lock: lock, PlanSHA256: planRef.SHA256, ModelSHA256: model.SHA256,
			ExecutionShards: 3, Metachains: 1, Cases: []CaseResult{{cases[0], disposition, evidence}}, PreimageEvidence: preimage, RulingEvidence: ruling, IndependentReview: review})
	}
	return inv, in, files
}
func hasIssue(r Report, code string) bool {
	for _, i := range r.Issues {
		if i.Code == code {
			return true
		}
	}
	return false
}
func TestSyntheticReceiptReconciliation(t *testing.T) {
	inv, in, files := fixture(t)
	r, err := Reconcile(inv, in, files)
	if err != nil || r.CreditGranted || len(r.Issues) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, s := range r.Slots {
		if s.Status != "SYNTHETIC_ONLY" {
			t.Fatal(s)
		}
	}
	in.Receipts[0].Supplier = "actual" // metadata label only, not actual evidence
	r, err = Reconcile(inv, in, files)
	if err != nil || r.CreditGranted || r.Slots[0].Status != "METADATA_MATCH" {
		t.Fatalf("%+v %v", r, err)
	}
}
func TestInventoryValidation(t *testing.T) {
	mutations := []func(*Inventory){
		func(i *Inventory) { i.Schema = "other" },
		func(i *Inventory) { i.Sources = append(i.Sources, i.Sources[0]) },
		func(i *Inventory) { i.BaseNode = "x" },
		func(i *Inventory) { i.Groups = nil },
		func(i *Inventory) { i.Slots = nil },
		func(i *Inventory) { i.Slots[0].ID = "" },
		func(i *Inventory) { i.Slots[0].CatalogueID = "" },
		func(i *Inventory) { i.Slots = append(i.Slots, i.Slots[0]) },
		func(i *Inventory) { i.Slots[0].SourceLine = 0 },
		func(i *Inventory) { i.Slots[0].SourceEnd = 0 },
		func(i *Inventory) { i.Slots[0].SourceSHA256 = "x" },
		func(i *Inventory) { i.Slots[0].Kind = "invalid" },
		func(i *Inventory) { i.Slots[0].Groups = []string{"G", "G"} },
		func(i *Inventory) { i.Groups[0].ID = "" },
		func(i *Inventory) { i.Groups[0].Category = "" },
		func(i *Inventory) { i.Groups = append(i.Groups, i.Groups[0]) },
		func(i *Inventory) { i.Groups[0].Slots = nil },
		func(i *Inventory) { i.Groups[0].Slots = []string{"S1", "S1"} },
		func(i *Inventory) { i.Groups[0].Slots = []string{"missing"} },
		func(i *Inventory) { i.Slots[0].Groups = nil },
		func(i *Inventory) { i.Groups[0].Slots = []string{"S1"} },
		func(i *Inventory) { i.Slots[0].Groups = append(i.Slots[0].Groups, "missing") },
	}
	for n, mut := range mutations {
		i, in, f := fixture(t)
		mut(&i)
		if _, err := Reconcile(i, in, f); err == nil {
			t.Fatalf("mutation %d not rejected", n)
		}
	}
}
func TestMetadataDiscrepancies(t *testing.T) {
	cases := []struct {
		name, code string
		change     func(*Inventory, *Input, fstest.MapFS)
	}{
		{"missing-source", "source_artifact", func(i *Inventory, _ *Input, f fstest.MapFS) { delete(f, i.Sources[0].Path) }},
		{"bad-lock", "expected_lock", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.ExpectedLock = Lock{} }},
		{"missing-plan", "missing_plan", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans = i.Plans[1:] }},
		{"missing-receipt", "missing_receipt", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts = i.Receipts[1:] }},
		{"orphan-plan", "orphan_plan", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].Slot = "unmapped" }},
		{"orphan-receipt", "orphan_receipt", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Slot = "unmapped" }},
		{"duplicate-plan", "duplicate_plan", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans = append(i.Plans, i.Plans[0]) }},
		{"duplicate-receipt", "duplicate_receipt", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts = append(i.Receipts, i.Receipts[0]) }},
		{"plan-kind", "plan_kind", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].Kind = "documentary" }},
		{"plan-empty", "plan_cases", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].Cases = nil }},
		{"plan-duplicate", "plan_cases", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].Cases = []string{"x", "x"} }},
		{"plan-basis", "plan_artifact", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].Cases = []string{"new"} }},
		{"plan-deps", "plan_dependencies", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].DependsOn = []string{"S1", "S1", "unknown"} }},
		{"plan-artifact", "plan_artifact", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].PlanArtifact.Path = "missing" }},
		{"plan-invalid-json", "plan_artifact", func(_ *Inventory, i *Input, f fstest.MapFS) {
			i.Plans[0].PlanArtifact = fixtureArtifact(f, "invalid", []byte("{"))
		}},
		{"model-digest", "model_artifact", func(_ *Inventory, i *Input, _ fstest.MapFS) {
			i.Plans[0].ModelArtifact.SHA256 = strings.Repeat("a", 64)
		}},
		{"scope-review", "scope_review", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[0].ScopeReview = Artifact{} }},
		{"supplier", "supplier", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Supplier = "unknown" }},
		{"receipt-kind", "receipt_kind", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Kind = "documentary" }},
		{"receipt-lock", "receipt_lock", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Lock.Node = strings.Repeat("b", 40) }},
		{"receipt-basis", "receipt_basis", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].ModelSHA256 = "other" }},
		{"topology", "topology", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].ExecutionShards = 2 }},
		{"receipt-duplicate", "duplicate_result", func(_ *Inventory, i *Input, _ fstest.MapFS) {
			i.Receipts[0].Cases = append(i.Receipts[0].Cases, i.Receipts[0].Cases[0])
		}},
		{"receipt-empty", "case_set", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Cases = nil }},
		{"case-set", "case_set", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Cases[0].ID = "new" }},
		{"case-failed", "case_not_passed", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Cases[0].Disposition = "FAIL" }},
		{"case-artifact", "case_artifact", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].Cases[0].Evidence.Path = "../outside" }},
		{"preimage", "preimage_evidence", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].PreimageEvidence = Artifact{} }},
		{"ruling", "ruling_evidence", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].RulingEvidence = Artifact{} }},
		{"independent-review", "independent_review", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].IndependentReview = Artifact{} }},
		{"findings", "open_findings", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Receipts[0].UnresolvedFindings = []string{"open"} }},
		{"generic-kind", "plan_kind", func(i *Inventory, in *Input, _ fstest.MapFS) {
			i.Slots[0].Kind = "qualification_or_disposition"
			in.Plans[0].Kind = "unknown"
		}},
		{"document-kind", "plan_kind", func(_ *Inventory, i *Input, _ fstest.MapFS) { i.Plans[1].Kind = "native_localnet" }},
		{"different-lock-component", "receipt_lock", func(_ *Inventory, i *Input, _ fstest.MapFS) {
			newLock := Lock{Node: i.ExpectedLock.Node, Components: map[string]string{}}
			for k, v := range i.ExpectedLock.Components {
				newLock.Components[k] = v
			}
			newLock.Components["tools"] = strings.Repeat("b", 64)
			i.Receipts[0].Lock = newLock
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i, in, f := fixture(t)
			tc.change(&i, &in, f)
			r, err := Reconcile(i, in, f)
			if err != nil || r.CreditGranted || !hasIssue(r, tc.code) {
				t.Fatalf("want %s, got %+v %v", tc.code, r, err)
			}
			// All cases invalidate S1 and its dependent S2, except
			// document-kind, which invalidates S2 alone.
			want := []SlotReport{{"S1", "INCOMPLETE"}, {"S2", "INCOMPLETE"}}
			wantGroup := GroupReport{Group: "G", Incomplete: 2, Status: "INCOMPLETE"}
			if tc.name == "document-kind" {
				want[0].Status = "SYNTHETIC_ONLY"
				wantGroup.Incomplete = 1
				wantGroup.Synthetic = 1
			}
			if !reflect.DeepEqual(r.Slots, want) || !reflect.DeepEqual(r.Groups, []GroupReport{wantGroup}) {
				t.Fatalf("want slots %+v and group %+v, got %+v %+v", want, wantGroup, r.Slots, r.Groups)
			}
		})
	}
}
func TestHelpers(t *testing.T) {
	if hexID("AB", 2) || hexID("zz", 2) || !hexID("ab", 2) {
		t.Fatal("hex")
	}
	if _, ok := uniqueIDs([]string{""}); ok {
		t.Fatal("empty ID")
	}
	if sameSet(map[string]bool{"x": true}, map[string]bool{"y": true}) {
		t.Fatal("different set")
	}
	if !kindMatches(Slot{Kind: "qualification_or_disposition"}, "documentary") {
		t.Fatal("kind")
	}
	if err := checkArtifact(nil, Artifact{}); err == nil {
		t.Fatal("nil fs")
	}
	_, in, _ := fixture(t)
	delete(in.ExpectedLock.Components, "tools")
	in.ExpectedLock.Components["other"] = strings.Repeat("a", 64)
	if validLock(in.ExpectedLock) {
		t.Fatal("missing lock field")
	}
}
func TestInvalidation(t *testing.T) {
	inv, in, _ := fixture(t)
	all := []string{"S1", "S2"}
	for _, tt := range []struct {
		name   string
		plans  []Plan
		direct []string
		review bool
		next   Lock
		want   []string
	}{
		{"all on unreviewed", in.Plans, nil, false, in.ExpectedLock, all},
		{"all on changed lock", in.Plans, nil, true, Lock{}, all},
		{"all on missing mapping", in.Plans[:1], nil, true, in.ExpectedLock, all},
		{"transitive", in.Plans, []string{"S1", "S1"}, true, in.ExpectedLock, all},
		{"single", in.Plans, []string{"S2"}, true, in.ExpectedLock, []string{"S2"}},
		{"unknown", in.Plans, []string{"other"}, true, in.ExpectedLock, all},
		{"none", in.Plans, nil, true, in.ExpectedLock, []string{}},
		{"duplicate", []Plan{in.Plans[0], in.Plans[0]}, nil, true, in.ExpectedLock, all},
		{"unknown dependency", []Plan{in.Plans[0], {Slot: "S2", DependsOn: []string{"other"}}}, nil, true, in.ExpectedLock, all},
		{"self dependency", []Plan{in.Plans[0], {Slot: "S2", DependsOn: []string{"S2"}}}, nil, true, in.ExpectedLock, all},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Invalidate(inv, in.ExpectedLock, tt.next, tt.plans, tt.direct, tt.review); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("%v want %v", got, tt.want)
			}
		})
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("read error") }

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, errors.New("write error") }
func TestRun(t *testing.T) {
	inv, in, f := fixture(t)
	ib := encode(t, inv)
	b := encode(t, in)
	var out bytes.Buffer
	if err := Run(bytes.NewReader(ib), bytes.NewReader(b), f, &out); err != nil {
		t.Fatal(err)
	}
	env, err := Decode[Envelope](&out)
	if err != nil || env.Report.CreditGranted || env.InventorySHA256 != digest(ib) || env.InputSHA256 != digest(b) {
		t.Fatalf("%+v %v", env, err)
	}
	in.ExpectedLock.Components["inventory"] = strings.Repeat("b", 64)
	out.Reset()
	if err := Run(bytes.NewReader(ib), bytes.NewReader(encode(t, in)), f, &out); err != nil {
		t.Fatal(err)
	}
	env, err = Decode[Envelope](&out)
	if err != nil || !hasIssue(env.Report, "inventory_lock") || env.Report.Slots[0].Status != "INCOMPLETE" {
		t.Fatal(env, err)
	}
	for _, tt := range []struct {
		ir, rr io.Reader
		w      io.Writer
	}{
		{errorReader{}, strings.NewReader("{}"), io.Discard}, {bytes.NewReader(ib), errorReader{}, io.Discard},
		{strings.NewReader("{"), bytes.NewReader(b), io.Discard}, {bytes.NewReader(ib), strings.NewReader("{"), io.Discard},
		{strings.NewReader("{}"), bytes.NewReader(b), io.Discard}, {bytes.NewReader(ib), bytes.NewReader(b), errorWriter{}},
	} {
		if err := Run(tt.ir, tt.rr, f, tt.w); err == nil {
			t.Fatal("wanted error")
		}
	}
	for _, s := range []string{"{} {}", "{\"unknown\":1}"} {
		if _, err := Decode[Input](strings.NewReader(s)); err == nil {
			t.Fatal("wanted strict decode rejection")
		}
	}
}

// inventoryShapeFixture exercises the required group cardinalities and the
// retained inventory's scale, not its historical source identities. All IDs
// and artifact bytes are test-only; actual records are supplied separately.
func inventoryShapeFixture(t *testing.T) (Inventory, fstest.MapFS) {
	t.Helper()
	files := fstest.MapFS{}
	source := fixtureArtifact(files, "synthetic-source", []byte("test-only source"))
	inv := Inventory{
		Schema: "sp274-inventory-v1", BaseNode: strings.Repeat("a", 40),
		Sources: []Artifact{source}, Scope: "test-only supplier; no actual qualification",
	}
	for _, cat := range []struct {
		name  string
		count int
	}{{"prototype", 21}, {"F2", 13}, {"F2.1", 6}, {"IA", 17}, {"SEC", 12}, {"SQ", 36}} {
		for n := 0; n < cat.count; n++ {
			inv.Groups = append(inv.Groups, Group{ID: fmt.Sprintf("%s-%d", cat.name, n+1), Category: cat.name})
		}
	}
	for n := 0; n < 1140; n++ {
		slot := Slot{ID: fmt.Sprintf("fixture-%d", n+1), CatalogueID: "synthetic-slot",
			SourceLine: n + 1, SourceEnd: n + 1, SourceSHA256: source.SHA256, Kind: "qualification_or_disposition"}
		// 105 groups, 122 linked slots, plus 1018 unassigned slots.
		// Preserve the ungrouped-slot behaviour as well as shared groups.
		group := n
		if n >= len(inv.Groups) {
			group = n - len(inv.Groups)
		}
		if n < 122 {
			slot.Groups = []string{inv.Groups[group].ID}
			inv.Groups[group].Slots = append(inv.Groups[group].Slots, slot.ID)
		}
		inv.Slots = append(inv.Slots, slot)
	}
	return inv, files
}

func TestInventoryShape(t *testing.T) {
	inv, files := inventoryShapeFixture(t)
	i, err := Decode[Inventory](bytes.NewReader(encode(t, inv)))
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateInventory(i); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, g := range i.Groups {
		counts[g.Category]++
	}
	if !reflect.DeepEqual(counts, map[string]int{"prototype": 21, "F2": 13, "F2.1": 6, "IA": 17, "SEC": 12, "SQ": 36}) || len(i.Slots) != 1140 {
		t.Fatal(counts, len(i.Slots))
	}
	for _, tc := range []struct {
		name   string
		files  fstest.MapFS
		issues int
	}{{"missing source", fstest.MapFS{}, 2282}, {"available source", files, 2281}} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Reconcile(i, Input{}, tc.files)
			if err != nil || r.CreditGranted || len(r.Slots) != 1140 || len(r.Groups) != 105 || len(r.Issues) != tc.issues {
				t.Fatal(err, r.CreditGranted, len(r.Slots), len(r.Groups), len(r.Issues))
			}
			for pos, s := range r.Slots {
				if s != (SlotReport{i.Slots[pos].ID, "INCOMPLETE"}) {
					t.Fatal(s)
				}
			}
			for pos, g := range r.Groups {
				want := GroupReport{Group: i.Groups[pos].ID, Incomplete: len(i.Groups[pos].Slots), Status: "INCOMPLETE"}
				if g != want {
					t.Fatalf("got %+v want %+v", g, want)
				}
			}
		})
	}
}

// runReceiptFile is an offline, explicitly rooted adapter for completed
// evidence artifacts. No external process is run and no existing report is
// overwritten.
func runReceiptFile(rootPath, inventoryPath, receiptPath, outPath string) error {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer root.Close()
	inventory, err := root.Open(inventoryPath)
	if err != nil {
		return err
	}
	defer inventory.Close()
	in, err := root.Open(receiptPath)
	if err != nil {
		return err
	}
	defer in.Close()
	if outPath == "" {
		return errors.New("report output path must be supplied")
	}
	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	runErr := Run(inventory, in, root.FS(), out)
	closeErr := out.Close()
	return errors.Join(runErr, closeErr)
}

func TestReceiptFile(t *testing.T) {
	root := t.TempDir()
	inv, in, files := fixture(t)
	ib, rb := encode(t, inv), encode(t, in)
	files["inventory.json"] = &fstest.MapFile{Data: ib}
	files["receipt.json"] = &fstest.MapFile{Data: rb}
	for name, file := range files {
		if err := os.WriteFile(filepath.Join(root, name), file.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(root, "report.json")
	if err := runReceiptFile(root, "inventory.json", "receipt.json", out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode[Envelope](bytes.NewReader(data))
	wantReport, wantErr := Reconcile(inv, in, files)
	if err != nil || wantErr != nil || got.InventorySHA256 != digest(ib) || got.InputSHA256 != digest(rb) ||
		got.Report.CreditGranted || len(got.Report.Issues) != 0 || !reflect.DeepEqual(got.Report, wantReport) {
		t.Fatalf("got %+v %v, want %+v %v", got, err, wantReport, wantErr)
	}
	if err := runReceiptFile(root, "inventory.json", "receipt.json", out); !errors.Is(err, os.ErrExist) {
		t.Fatalf("want existing report refusal, got %v", err)
	}
	after, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatal("existing report changed", err)
	}
	for _, paths := range [][2]string{{"absent", "receipt.json"}, {"inventory.json", "absent"}} {
		newOut := filepath.Join(root, "not-created")
		if err := runReceiptFile(root, paths[0], paths[1], newOut); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("want missing input refusal, got %v", err)
		}
		if _, err := os.Stat(newOut); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("report created on missing input: %v", err)
		}
	}
	if err := runReceiptFile(root, "inventory.json", "receipt.json", ""); err == nil || err.Error() != "report output path must be supplied" {
		t.Fatalf("want explicit output refusal, got %v", err)
	}
}

// TestRetainedReceiptReplay is an opt-in evidence replay. The caller supplies
// both inventory and receipt paths relative to the evidence root; no product
// repository artifact is assumed. The ordinary suite uses in-test fixtures.
func TestRetainedReceiptReplay(t *testing.T) {
	root := os.Getenv("DRWA_RECONCILE_ROOT")
	inventory := os.Getenv("DRWA_RECONCILE_INVENTORY")
	receipt := os.Getenv("DRWA_RECONCILE_RECEIPT")
	out := os.Getenv("DRWA_RECONCILE_REPORT")
	if root == "" && inventory == "" && receipt == "" && out == "" {
		t.Skip("no supplied evidence replay inputs")
	}
	if root == "" || inventory == "" || receipt == "" || out == "" {
		t.Fatal("all evidence replay inputs must be supplied explicitly")
	}
	if err := runReceiptFile(root, inventory, receipt, out); err != nil {
		t.Fatal(err)
	}
}

func TestDeclaredDependencyAndOwner(t *testing.T) {
	inv, in, files := fixture(t)
	in.Receipts[1].Supplier = "actual" // fixture metadata, not real evidence
	r, err := Reconcile(inv, in, files)
	if err != nil || r.Slots[1].Status != "SYNTHETIC_ONLY" || r.Groups[0].Status != "SYNTHETIC_ONLY" {
		t.Fatal(r, err)
	}
	in.Receipts[0].Supplier = "actual"
	r, err = Reconcile(inv, in, files)
	if err != nil || r.Groups[0].Status != "METADATA_MATCH" {
		t.Fatal(r, err)
	}
	in.Receipts[0].UnresolvedFindings = []string{"unresolved"}
	r, err = Reconcile(inv, in, files)
	if err != nil || !hasIssue(r, "dependency_incomplete") || r.Groups[0].Incomplete != 2 {
		t.Fatal(r, err)
	}
	inv.Slots[0].Owners = []string{"other"}
	r, err = Reconcile(inv, in, files)
	if err != nil || !hasIssue(r, "plan_owner") {
		t.Fatal(r, err)
	}
}

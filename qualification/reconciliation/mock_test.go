package reconciliation

import "testing"

func TestMockGateQ(t *testing.T) {
	inv, in, files := fixture(t)
	report, err := Reconcile(inv, in, files)
	if err != nil {
		t.Fatal(err)
	}
	mock := MockGateQ(report)
	if mock.FormalGate || mock.CreditGranted || mock.Recommendation != "TEST_SUPPLIER_ONLY" || len(mock.Criteria) != 6 {
		t.Fatal(mock)
	}
	for _, c := range mock.Criteria {
		if c.Status != "SYNTHETIC_ONLY" {
			t.Fatal(c)
		}
	}

	for i := range in.Receipts {
		in.Receipts[i].Supplier = "actual"
	} // synthetic fixture metadata only
	report, err = Reconcile(inv, in, files)
	if err != nil {
		t.Fatal(err)
	}
	mock = MockGateQ(report)
	if mock.Recommendation != "REVIEW_RECOMMENDED" || mock.FormalGate || mock.CreditGranted {
		t.Fatal(mock)
	}
	for _, c := range mock.Criteria {
		if c.Status != "METADATA_PRESENT_REVIEW_REQUIRED" || c.IssueCount != 0 {
			t.Fatal(c)
		}
	}

	in.Receipts[0].UnresolvedFindings = []string{"unresolved"}
	report, err = Reconcile(inv, in, files)
	if err != nil {
		t.Fatal(err)
	}
	mock = MockGateQ(report)
	if mock.Recommendation != "DEFER_REVIEW" || mock.Criteria[5].Status != "INCOMPLETE" {
		t.Fatal(mock)
	}

	if m := MockGateQ(Report{}); m.Recommendation != "DEFER_REVIEW" || m.Criteria[0].Status != "INCOMPLETE" {
		t.Fatal(m)
	}
	if m := MockGateQ(Report{Slots: []SlotReport{{"S", "METADATA_MATCH"}}, CreditGranted: true}); m.Recommendation != "DEFER_REVIEW" || m.CreditGranted {
		t.Fatal(m)
	}
}

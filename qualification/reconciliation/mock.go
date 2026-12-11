package reconciliation

// MockCriterion is a non-crediting documentary review item, not a gate.
type MockCriterion struct {
	ID                string `json:"id"`
	Status            string `json:"status"`
	ReviewRequirement string `json:"review_requirement"`
	IssueCount        int    `json:"issue_count"`
}
type MockReport struct {
	Recommendation string          `json:"recommendation"`
	Criteria       []MockCriterion `json:"criteria"`
	CreditGranted  bool            `json:"credit_granted"`
	FormalGate     bool            `json:"formal_gate"`
}

// MockGateQ implements the TQ-013 #2 recommendation from reconciled receipt
// metadata only. Even matching metadata requires independent review of the
// actual preimages, signed rulings, source lock, and case results.
func MockGateQ(report Report) MockReport {
	definitions := []struct {
		id          string
		requirement string
		codes       []string
	}{
		{"artifact_existence", "Inspect exact referenced artifacts and owning applicability; existence/digest is not sufficient evidence.",
			[]string{"source_artifact", "plan_artifact", "model_artifact", "scope_review", "case_artifact", "independent_review"}},
		{"preimage_reproducibility", "Review the actual independent preimage reproduction receipt; metadata does not reproduce it.",
			[]string{"preimage_evidence", "missing_receipt"}},
		{"signed_rulings", "Independently check owner ruling identity, actual signature and scope; file identity alone does not validate a ruling.",
			[]string{"ruling_evidence", "missing_receipt"}},
		{"source_lock_consistency", "Match the independently admitted lock and actual distributed tuple, configuration, tools, and expected model.",
			[]string{"expected_lock", "receipt_lock", "receipt_basis", "inventory_lock", "source_artifact", "topology"}},
		{"planned_executed_equality", "Inspect the reviewed plan, actual execution and reverse trace; submitted ID equality is not case adequacy.",
			[]string{"plan_cases", "case_set", "duplicate_result", "plan_artifact", "case_not_passed", "missing_plan", "missing_receipt", "orphan_plan", "orphan_receipt", "duplicate_plan", "duplicate_receipt", "plan_kind", "receipt_kind", "plan_owner", "supplier"}},
		{"unresolved_required_findings", "Review all unresolved findings, source closure and omitted dependencies; missing mapping never waives a requirement.",
			[]string{"open_findings", "plan_dependencies", "dependency_incomplete", "missing_plan", "missing_receipt", "independent_review"}},
	}
	out := MockReport{Recommendation: "REVIEW_RECOMMENDED", Criteria: make([]MockCriterion, 0, len(definitions))}
	incomplete := len(report.Slots) == 0 || len(report.Issues) > 0 || report.CreditGranted
	synthetic := false
	for _, s := range report.Slots {
		switch s.Status {
		case "METADATA_MATCH":
		case "SYNTHETIC_ONLY":
			synthetic = true
		default:
			incomplete = true
		}
	}
	for _, d := range definitions {
		c := MockCriterion{ID: d.id, Status: "METADATA_PRESENT_REVIEW_REQUIRED", ReviewRequirement: d.requirement}
		for _, i := range report.Issues {
			if contains(d.codes, i.Code) {
				c.IssueCount++
			}
		}
		if len(report.Slots) == 0 || c.IssueCount > 0 {
			c.Status = "INCOMPLETE"
		} else if synthetic {
			c.Status = "SYNTHETIC_ONLY"
		}
		out.Criteria = append(out.Criteria, c)
	}
	if incomplete {
		out.Recommendation = "DEFER_REVIEW"
	} else if synthetic {
		out.Recommendation = "TEST_SUPPLIER_ONLY"
	}
	return out
}

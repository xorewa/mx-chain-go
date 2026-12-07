package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Requalify the approved positive synthetic constitution on the current
// integrated descendant, using the independent reference model and its
// existing scopedAuthorityReader fixture. No native appointment is installed.
func TestQualR41SP227AdmittedConstitution(t *testing.T) {
	all := qualSP227Rosters(t)
	programmes := qualSP227Programmes(all)
	require.Len(t, programmes, 6)
	for _, programme := range programmes {
		t.Run(programme, func(t *testing.T) {
			b := qualSP227BenchNew(t, all, programme)
			admitted := 0
			for _, c := range qualSP227Configurations() {
				want := qualSP227ModelVerified(c)
				if !want.admit {
					continue
				}
				b.load(t, c)
				proofs, bindings, err := scopedAuthorityPlan(b.f.r, b.f.s.v)
				require.NoError(t, err)
				require.ElementsMatch(t, want.proofs, proofs)
				require.ElementsMatch(t, want.bindings, bindings)
				require.NoError(t, b.verify(b.proofs(t, want.proofs)))
				admitted++
			}
			require.Equal(t, 452, admitted)
			t.Logf("admitted synthetic constitution cells: %d", admitted)
		})
	}
}

// The admitted P09 alternative cases are a synthetic policy data matrix,
// not real claim adjudication. Only model-admitted configurations are
// exercised, with the existing labelled test-scoped evidence supplier.
func TestQualR41SP227AdmittedCancellationMatrix(t *testing.T) {
	all := qualSP227Rosters(t)
	for _, programme := range qualSP227Programmes(all) {
		t.Run(programme, func(t *testing.T) {
			b := qualSP227BenchNew(t, all, programme)
			admitted := 0
			for _, high := range []bool{false, true} {
				for _, claim := range []string{"", "UNAVAILABLE", "COMPROMISED"} {
					for _, lost := range [][]string{nil, {scopedPA}, {scopedPR}, {scopedPA, scopedPR}, {scopedATA}} {
						c := qualSP227Healthy(scopedCEBCancellation, scopedCancel, "", high, false, false)
						c.claim, c.lost, c.targetRole = claim, lost, scopedATA
						if claim != "" {
							c.evidence = "ok"
						}
						want := qualSP227ModelVerified(c)
						if !want.admit {
							continue
						}
						b.load(t, c)
						proofs, bindings, err := scopedAuthorityPlan(b.f.r, b.f.s.v)
						require.NoError(t, err)
						require.ElementsMatch(t, want.proofs, proofs)
						require.ElementsMatch(t, want.bindings, bindings)
						require.NoError(t, b.verify(b.proofs(t, want.proofs)))
						admitted++
					}
				}
			}
			require.Equal(t, 16, admitted, "admitted P09 cells in the independent matrix")
			t.Logf("admitted synthetic cancellation cells: %d", admitted)
		})
	}
}

// The later adopted control rows have their own literal requirements, beyond
// the original independent P01-P17 matrix. Exercise each with the ordinary
// signed synthetic proof, for all six programme rosters.
func TestQualR41SP227AdmittedControlCertificates(t *testing.T) {
	all := qualSP227Rosters(t)
	rows := []struct {
		name, lifecycle, activation, role, kind string
		use                                     scopedAuthorityUse
	}{
		{"seal", "SETUP", "Active", scopedPA, "approval", scopedSetupSeal},
		{"open", "SETUP_SEALED", "Active", scopedPA, "approval", scopedSetupOpen},
		{"admission", "ACTIVE", "BootstrapDeny", scopedIPAA, "admission", scopedAdmissionDecisionRecord},
	}
	for _, programme := range qualSP227Programmes(all) {
		t.Run(programme, func(t *testing.T) {
			b := qualSP227BenchNew(t, all, programme)
			for _, row := range rows {
				t.Run(row.name, func(t *testing.T) {
					c := qualSP227Healthy(row.use, scopedDirect, "", false, false, false)
					c.lrc, c.activation = row.lifecycle, row.activation
					b.load(t, c)
					want := []scopedAuthorityRequirement{{role: row.role, kind: row.kind, source: scopedCurrent}}
					proofs, bindings, err := scopedAuthorityPlan(b.f.r, b.f.s.v)
					require.NoError(t, err)
					require.Equal(t, want, proofs)
					require.Equal(t, want, bindings)
					require.NoError(t, b.verify(b.proofs(t, want)))
				})
			}
		})
	}
}

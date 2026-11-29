package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-38, Part A L1749-1750: "Routine `SETUP -> SETUP_SEALED` and qualified
// open/resume under an unchanged current CEB remain Program Administration
// control operations." The two uses of the scoped authority check: one
// certificate of the current Program Administration set, kind approval,
// direct; the seal only from SETUP and the open only from SETUP_SEALED, on an
// activated token. Synthetic rosters, as every row of this table.
func TestQualSP238SetupSealAndOpenAreProgramAdministrationControlOperations(t *testing.T) {
	all := qualSP227Rosters(t)
	world := func(use scopedAuthorityUse, lrc string) *qualSP227Constitution {
		f := qualSP227ConstitutionNew(t, all, qualSP227Programmes(all)[0])
		f.r.use, f.r.phase = use, scopedDirect
		f.s.v.activation, f.s.v.lrc, f.s.v.status = "Active", lrc, ""
		f.bindRequest()
		return f
	}
	approval := []scopedAuthorityRequirement{qualSP227Want(scopedPA, "approval", scopedCurrent)}
	for _, c := range []struct {
		name string
		use  scopedAuthorityUse
		from string
	}{{"seal", scopedSetupSeal, "SETUP"}, {"open", scopedSetupOpen, "SETUP_SEALED"}} {
		f := world(c.use, c.from)
		proofs := f.sign(t, approval)
		require.NoError(t, f.verify(proofs), c.name)

		// Exactly one certificate, of Program Administration, kind approval,
		// of the current set.
		require.Error(t, f.verify(nil), "%s without a certificate", c.name)
		for label, wants := range map[string][]scopedAuthorityRequirement{
			"the Program Recovery Authority instead":               {qualSP227Want(scopedPR, "approval", scopedCurrent)},
			"the admission authority instead":                      {qualSP227Want(scopedIPAA, "approval", scopedCurrent)},
			"the proposed Program Administration set":              {qualSP227Want(scopedPA, "approval", scopedProposed)},
			"a Program Administration certificate of another kind": {qualSP227Want(scopedPA, "request", scopedCurrent)},
			"two certificates":                                     {qualSP227Want(scopedPA, "approval", scopedCurrent), qualSP227Want(scopedPR, "approval", scopedCurrent)},
		} {
			require.Error(t, f.verify(f.sign(t, wants)), "%s: %s", c.name, label)
		}

		// Only from its own lifecycle state, only on an activated token, only directly.
		for _, lrc := range []string{"SETUP", "SETUP_SEALED", "OPEN", "REQUALIFYING", "WIND_DOWN", "RETIRED", ""} {
			if lrc == c.from {
				continue
			}
			other := world(c.use, lrc)
			require.Error(t, other.verify(other.sign(t, approval)), "%s from %q", c.name, lrc)
		}
		inactive := world(c.use, c.from)
		inactive.s.v.activation = "BootstrapDeny"
		require.Error(t, inactive.verify(inactive.sign(t, approval)), "%s before activation", c.name)
		for _, phase := range []scopedAuthorityPhase{scopedPropose, scopedAuthorize, scopedStart, scopedArm, scopedDrive, scopedCancel} {
			phased := world(c.use, c.from)
			phased.r.phase = phase
			phased.bindRequest()
			require.Error(t, phased.verify(phased.sign(t, approval)), "%s in phase %d", c.name, phase)
		}
		purposed := world(c.use, c.from)
		purposed.r.purpose = "SETUP"
		purposed.bindRequest()
		require.Error(t, purposed.verify(purposed.sign(t, approval)), "%s with a purpose text", c.name)
	}

	// A seal certificate is not an open certificate, and neither is a
	// certificate of another use of the same set and kind.
	seal := world(scopedSetupSeal, "SETUP")
	sealed := seal.sign(t, approval)
	open := world(scopedSetupOpen, "SETUP_SEALED")
	require.Error(t, open.verify(sealed), "the seal's certificate presented for the open")
	opened := open.sign(t, approval)
	require.NoError(t, open.verify(opened))
	require.Error(t, seal.verify(opened), "the open's certificate presented for the seal")
	// The two uses are the last coordinates of the table: no earlier use's
	// number, and so no earlier certificate's bytes, changed.
	require.Equal(t, scopedProgrammeRecovery+1, scopedSetupSeal)
	require.Equal(t, scopedSetupSeal+1, scopedSetupOpen)
}

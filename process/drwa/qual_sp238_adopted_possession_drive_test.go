package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// DEFECTS 61 (Lane H's measured pre-check of f60afb6f23): the scope-appointment
// row's adopted evidence (owner decision 114 item 3 part 2) must be refused on
// every other row - including a business DRIVE, whose plan (scopedAuthorityPlan,
// the scopedDrive phase) asks for no proof at all, so that the adopted loop
// would verify nothing and accept it. On SP2-27's own drive cases (P16_drive,
// P16_rotation_drive: a CEB change and a role rotation IN_PROGRESS, started
// material surviving a later current rotation), each built exactly as SP2-27's
// test builds it: the drive with no proof is accepted (control, SP2-27's
// adopted policy), and the same drive whose view carries an adopted
// verification - one that admits everything - is refused.
func TestQualSP238TheAdoptedEvidenceIsRefusedOnABusinessDrive(t *testing.T) {
	all := qualSP227Rosters(t)
	programme := all[0].Programme
	for name, use := range map[string]scopedAuthorityUse{"P16_drive": scopedCEBChange, "P16_rotation_drive": scopedRoleRotation} {
		build := func() *qualSP227Constitution {
			f := qualSP227ConstitutionNew(t, all, programme)
			f.r.use, f.r.phase = use, scopedDrive
			v := &f.s.v
			v.targetRole = scopedSA
			v.providerRole = scopedSA
			v.status = "IN_PROGRESS"
			v.time = qualGovernedContext(t, f.clock, core.MetachainShardId, 121)
			v.current = nil
			v.proposed = nil
			f.bindRequest()
			return f
		}
		require.NoError(t, build().verify(nil), "%s: control, the drive with no proof", name)
		f := build()
		calls := 0
		f.s.v.adoptedPossession = func(string, scopedAuthoritySet) error {
			calls++
			return nil
		}
		require.ErrorIs(t, f.verify(nil), errInvalidAuthoritySignatures, "%s: a drive's view carrying the adopted evidence", name)
		require.Zero(t, calls, "%s: refused at the rule, the adopted verification never called", name)
	}
}

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): LANE E's *registrationCallOwner.RegisterTokenForAuthenticatedCreation
// 8/9, tested by Lane S at Claude A's direction. The uncovered return is L204-206,
// a successful owned registration that returns no output. MEASURED here as not
// reachable: a creator that names a valid token but returns no output (or an
// output that is not Ok) is refused INSIDE the registration
// (registryRegistration.go L225, prepareRegistration: "output == nil ||
// output.ReturnCode != vmcommon.Ok"), with nothing registered, and on
// success prepareRegistration returns that same output (L310), which the
// owned paths pass on unchanged (registrationRecords.go L448-466,
// registrationCandidate.go L392-419). Evidence for the per-line proof (owner
// decision 114 item 1); the control registers.
func TestQualCICovARegistrationWithoutTheCreatorsOutputIsRefusedInside(t *testing.T) {
	for label, out := range map[string]*vmcommon.VMOutput{
		"no output":             nil,
		"an output that failed": {ReturnCode: vmcommon.UserError},
	} {
		t.Run(label, func(t *testing.T) {
			f := qualRegistrationAdmission(t, core.FungibleESDT)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			err = f.register(t, func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
				return []byte("TOKEN-abcdef"), out, nil
			})
			require.ErrorIs(t, err, ErrInvalidRegistryRegistration, "refused by the registration itself")
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after, "nothing registered")
			_, _, err = f.owner.records.registeredToken([]byte("TOKEN-abcdef"))
			require.Error(t, err, "no association")
		})
	}
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	require.NoError(t, f.register(t, qualRegistrationCreator(t, "TOKEN-abcdef")), "the control")
}

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The live-store reservation is a separate native prerequisite, not a
// statement of INITIAL. No history/source or positive factor is supplied.
func TestQualF2Owner210InitialUsesActualProtectedStore(t *testing.T) {
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	owner := &FinalityImport{args: ArgsFinalityImport{Accounts: db}}
	require.ErrorIs(t, (*FinalityImport)(nil).verifyNativeInitialProtection(), ErrFinalityImport)
	require.ErrorIs(t, (&FinalityImport{}).verifyNativeInitialProtection(), ErrFinalityImport)
	require.ErrorIs(t, db.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	missingReservation := owner.verifyNativeInitialProtection()
	require.ErrorIs(t, missingReservation, ErrFinalityImport)
	require.ErrorIs(t, missingReservation, state.ErrDRWANetworkPlaneHead, "the live-store failure stays in the returned chain")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(missingReservation))
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	require.NoError(t, owner.verifyNativeInitialProtection())
	require.ErrorIs(t, owner.VerifyNativeMetaInitialPlane(nil), ErrFinalityImport)
	owner.args.Accounts = struct{ state.AccountsAdapter }{db}
	require.ErrorIs(t, owner.verifyNativeInitialProtection(), ErrFinalityImport)
}

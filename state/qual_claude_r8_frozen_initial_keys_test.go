package state_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// R-8 M1 premise (DESIGN_REVIEW_R3 C-2, C-3): after genesis, the classified
// store freezes the network-plane head AND the INITIAL minimum keys. A
// metachain block whose execution writes any of them cannot save the system
// account, so that block fails on every honest node; no committed metachain
// state after genesis records a plane or minimum change. Ordinary system-
// account items keep their native path.
func TestQualClaudeR8FrozenInitialKeysAfterGenesis(t *testing.T) {
	for _, version := range []struct {
		name  string
		flags []core.EnableEpochFlag
	}{
		{name: "legacy"},
		{name: "auto-balanced", flags: []core.EnableEpochFlag{common.AutoBalanceDataTriesFlag}},
	} {
		t.Run(version.name, func(t *testing.T) {
			qualClaudeR8FrozenInitialKeys(t, version.flags)
		})
	}
}

func qualClaudeR8FrozenInitialKeys(t *testing.T, flags []core.EnableEpochFlag) {
	frozen := []string{
		common.DRWANetworkPlaneHeadKey,
		core.ProtectedKeyPrefix + "DRWA@plane@state",
		core.ProtectedKeyPrefix + "DRWA@profile@minimum",
		core.ProtectedKeyPrefix + "DRWA@param@maxEverRegulatedTokens",
		core.ProtectedKeyPrefix + "DRWA@param@registryProofBytes",
	}
	db := integrationtests.CreateAccountsDB(testscommon.CreateMemUnit(), enableEpochsHandlerMock.NewEnableEpochsHandlerStub(flags...))
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	put := func(key, value []byte) error {
		account, err := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
		return db.SaveAccount(account)
	}
	// Genesis provisioning writes the minimum keys before the freeze.
	for _, key := range frozen[1:] {
		require.NoError(t, put([]byte(key), []byte("genesis value")))
	}
	genesis, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	for _, frozenKey := range frozen {
		// Both physical coordinates: the raw key, and the hashed key that is
		// its auto-balanced slot (a legacy write of those bytes lands there).
		for _, key := range []string{frozenKey, string(integrationtests.TestHasher.Compute(frozenKey))} {
			for _, value := range [][]byte{[]byte("changed after genesis"), nil} {
				require.ErrorIs(t, put([]byte(key), value), state.ErrDRWANetworkPlaneHead, frozenKey)
				require.Zero(t, db.JournalLen(), frozenKey)
				root, rootErr := db.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, genesis, root, frozenKey)
			}
		}
	}
	// Ordinary system-account items are unchanged.
	require.NoError(t, put([]byte("ordinary-system-fixture"), []byte("value")))
}

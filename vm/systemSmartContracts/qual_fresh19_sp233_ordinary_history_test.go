package systemSmartContracts

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// The ordinary creation records on either side of the cleanup-flag boundary
// must remain distinct after native commit/reopen. No regulated action,
// readiness credit or authoritative allocation is produced by this fixture.
func TestQualFresh19SP233OrdinaryRoleHistoryAcrossCleanupBoundary(t *testing.T) {
	e, _, accounts, _, _, _ := qualNativeRegistration(t)
	flags := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	type specimen struct {
		ticker, family string
		cleanup        bool
		owner, id, raw []byte
	}
	tokens := []specimen{
		{ticker: "BEFORE", family: core.FungibleESDT, owner: bytes.Repeat([]byte{1}, 32)},
		{ticker: "AFTER", family: core.DynamicSFTESDT, cleanup: true, owner: bytes.Repeat([]byte{2}, 32)},
		{ticker: "LATER", family: core.MetaESDT, cleanup: true, owner: bytes.Repeat([]byte{3}, 32)},
	}
	reader, err := NewDRWABurnRoleReader(accounts, e.marshalizer)
	require.NoError(t, err)
	read := func(s specimen) {
		t.Helper()
		granted, err := reader.HasBurnForAllRole(s.id)
		require.NoError(t, err)
		require.Equal(t, s.cleanup, granted)
		family, err := reader.TokenFamily(s.id)
		require.NoError(t, err)
		require.Equal(t, []byte(s.family), family)
		admin, err := reader.TokenAdminRecord(s.id)
		require.NoError(t, err)
		require.Equal(t, s.owner, admin.Owner)
		require.Equal(t, []byte(s.family), admin.TokenType)
		require.Equal(t, s.raw, qualNativeRegistrationValue(t, accounts, core.ESDTSCAddress, s.id))
	}
	for i := range tokens {
		s := &tokens[i]
		flags.RemoveActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
		if s.cleanup {
			flags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
		}
		id, token, err := e.createNewToken(s.owner, []byte("OrdinaryToken"), []byte(s.ticker),
			big.NewInt(0), 0, nil, []byte(s.family))
		require.NoError(t, err)
		s.id = bytes.Clone(id)
		s.raw, err = e.marshalizer.Marshal(token)
		require.NoError(t, err)
		for j := 0; j < i; j++ {
			require.NotEqual(t, tokens[j].id, s.id)
		}
		// Apply exactly the ordinary native creation record to the account.
		a, err := accounts.GetExistingAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		user := a.(state.UserAccountHandler)
		require.NoError(t, user.SaveKeyValue(s.id, s.raw))
		require.NoError(t, accounts.SaveAccount(user))
		root, err := accounts.Commit()
		require.NoError(t, err)
		require.NoError(t, accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		// Recheck older as well as newer records against independent input
		// values, in the reverse of their insertion order.
		for j := i; j >= 0; j-- {
			read(tokens[j])
		}
		after, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Zero(t, accounts.JournalLen())
	}
}

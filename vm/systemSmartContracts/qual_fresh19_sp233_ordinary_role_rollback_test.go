package systemSmartContracts

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A local ordinary record observed before rollback must disappear from all
// three read-only views after rollback, without disturbing an older record.
func TestQualFresh19SP233OrdinaryRoleViewsTrackStoreRollback(t *testing.T) {
	e, _, accounts, _, _, _ := qualNativeRegistration(t)
	flags := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
	add := func(ticker, family string, owner []byte) []byte {
		t.Helper()
		id, token, err := e.createNewToken(owner, []byte("OrdinaryToken"), []byte(ticker),
			big.NewInt(0), 0, nil, []byte(family))
		require.NoError(t, err)
		raw, err := e.marshalizer.Marshal(token)
		require.NoError(t, err)
		a, err := accounts.GetExistingAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		user := a.(state.UserAccountHandler)
		require.NoError(t, user.SaveKeyValue(id, raw))
		require.NoError(t, accounts.SaveAccount(user))
		return bytes.Clone(id)
	}
	owner := bytes.Repeat([]byte{1}, 32)
	committed := add("COMMIT", core.FungibleESDT, owner)
	root, err := accounts.Commit()
	require.NoError(t, err)
	reader, err := NewDRWABurnRoleReader(accounts, e.marshalizer)
	require.NoError(t, err)
	original, err := reader.TokenAdminRecord(committed)
	require.NoError(t, err)
	require.Equal(t, owner, original.Owner)
	snapshot := accounts.JournalLen()
	transient := add("TRANSIENT", core.MetaESDT, bytes.Repeat([]byte{2}, 32))
	require.NotEqual(t, committed, transient)
	granted, err := reader.HasBurnForAllRole(transient)
	require.NoError(t, err)
	require.True(t, granted)
	family, err := reader.TokenFamily(transient)
	require.NoError(t, err)
	require.Equal(t, []byte(core.MetaESDT), family)
	transientAdmin, err := reader.TokenAdminRecord(transient)
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{2}, 32), transientAdmin.Owner)
	require.Equal(t, []byte(core.MetaESDT), transientAdmin.TokenType)

	require.NoError(t, accounts.RevertToSnapshot(snapshot))
	gotRole, err := reader.HasBurnForAllRole(transient)
	require.ErrorIs(t, err, ErrDRWABurnRoleRead)
	require.False(t, gotRole)
	gotFamily, err := reader.TokenFamily(transient)
	require.ErrorIs(t, err, ErrDRWABurnRoleRead)
	require.Nil(t, gotFamily)
	gotAdmin, err := reader.TokenAdminRecord(transient)
	require.ErrorIs(t, err, ErrDRWABurnRoleRead)
	require.Equal(t, vm.DRWATokenAdminRecord{}, gotAdmin)

	granted, err = reader.HasBurnForAllRole(committed)
	require.NoError(t, err)
	require.True(t, granted)
	family, err = reader.TokenFamily(committed)
	require.NoError(t, err)
	require.Equal(t, []byte(core.FungibleESDT), family)
	again, err := reader.TokenAdminRecord(committed)
	require.NoError(t, err)
	require.Equal(t, original, again)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, snapshot, accounts.JournalLen())
}

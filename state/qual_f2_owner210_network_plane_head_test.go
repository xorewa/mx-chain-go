package state_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualF2Owner210FrozenNativeSystemAccount(t *testing.T) {
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	load := func(address []byte) state.UserAccountHandler {
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		return account.(state.UserAccountHandler)
	}
	put := func(key, value []byte) {
		account := load(core.SystemAccountAddress)
		require.NoError(t, account.SaveKeyValue(key, value))
		require.NoError(t, db.SaveAccount(account))
	}
	ordinary := []byte("ordinary-system-fixture")
	key := []byte(common.DRWANetworkPlaneHeadKey)
	put(ordinary, []byte("first"))
	first, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	put(ordinary, []byte("second"))
	second, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	for _, value := range [][]byte{[]byte("unavailable control fixture"), nil} {
		account := load(core.SystemAccountAddress)
		require.NoError(t, account.SaveKeyValue(key, value))
		require.ErrorIs(t, db.SaveAccount(account), state.ErrDRWANetworkPlaneHead)
		require.Zero(t, db.JournalLen())
		root, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, second, root)
	}
	require.ErrorIs(t, db.ImportAccount(load(core.SystemAccountAddress)), state.ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, db.RemoveAccount(core.SystemAccountAddress), state.ErrDRWANetworkPlaneHead)
	user := bytes.Repeat([]byte{42}, 32)
	account := load(user)
	account.IncreaseNonce(1)
	require.NoError(t, db.SaveAccount(account))
	require.NoError(t, db.RemoveAccount(user))
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(first)))
	require.Zero(t, db.JournalLen())
	actual, _, err := load(core.SystemAccountAddress).RetrieveValue(ordinary)
	require.NoError(t, err)
	require.Equal(t, []byte("first"), actual)
	account = load(core.SystemAccountAddress)
	require.NoError(t, account.SaveKeyValue(key, nil))
	require.ErrorIs(t, db.SaveAccount(account), state.ErrDRWANetworkPlaneHead)
}

func TestQualF2Owner210UnavailableHistoricalHead(t *testing.T) {
	for _, version := range []struct {
		name  string
		flags []core.EnableEpochFlag
	}{
		{name: "legacy"},
		{name: "auto-balanced", flags: []core.EnableEpochFlag{common.AutoBalanceDataTriesFlag}},
	} {
		t.Run(version.name, func(t *testing.T) {
			qualF2Owner210UnavailableHistoricalHead(t, version.flags)
		})
	}
}

func qualF2Owner210UnavailableHistoricalHead(t *testing.T, flags []core.EnableEpochFlag) {
	db := integrationtests.CreateAccountsDB(testscommon.CreateMemUnit(), enableEpochsHandlerMock.NewEnableEpochsHandlerStub(flags...))
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store := func(key, value []byte) []byte {
		account, err := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, db.SaveAccount(account))
		root, err := db.Commit()
		require.NoError(t, err)
		return root
	}
	first := store([]byte("ordinary-system-fixture"), []byte("first"))
	// Labelled pre-construction historical data, not a runtime plane or proof.
	unqualified := store([]byte(common.DRWANetworkPlaneHeadKey), []byte("unavailable historical fixture"))
	require.ErrorIs(t, db.EnforceDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(first)))
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	require.ErrorIs(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(unqualified)), state.ErrDRWANetworkPlaneHead)
	actual, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, first, actual)
	require.Zero(t, db.JournalLen())
}

// Actual persistent native fixture. Reopening must install the reservation
// again at construction; the previous in-memory control is no INITIAL marker.
func TestQualF2Owner210PersistentRestartAndOrdinaryDifferential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native")
	db, closeDB := f2OpenCommittedReadFixture(t, path)
	reference, _ := f2OpenCommittedReadFixture(t, filepath.Join(t.TempDir(), "reference"))
	key := []byte("ordinary-system-fixture")
	put := func(store *state.AccountsDB, value []byte) {
		account, err := store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, store.SaveAccount(account))
	}
	require.ErrorIs(t, db.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	put(db, []byte("first"))
	put(reference, []byte("first"))
	require.ErrorIs(t, db.EnforceDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	first, err := db.Commit()
	require.NoError(t, err)
	expected, err := reference.Commit()
	require.NoError(t, err)
	require.Equal(t, expected, first)
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	require.NoError(t, db.VerifyDRWANetworkPlaneHeadProtection())
	put(db, []byte("second"))
	put(reference, []byte("second"))
	second, err := db.Commit()
	require.NoError(t, err)
	expected, err = reference.Commit()
	require.NoError(t, err)
	require.Equal(t, expected, second)
	closeDB()
	reopened, _ := f2OpenCommittedReadFixture(t, path)
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(second)))
	require.ErrorIs(t, reopened.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	require.NoError(t, reopened.EnforceDRWANetworkPlaneHead())
	require.NoError(t, reopened.VerifyDRWANetworkPlaneHeadProtection())
	ordinary, err := reopened.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	got, _, err := ordinary.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, []byte("second"), got)
	require.NoError(t, ordinary.(state.UserAccountHandler).SaveKeyValue([]byte(common.DRWANetworkPlaneHeadKey), nil))
	require.ErrorIs(t, reopened.SaveAccount(ordinary), state.ErrDRWANetworkPlaneHead)
	actual, err := reopened.RootHash()
	require.NoError(t, err)
	require.Equal(t, second, actual)
	require.Zero(t, reopened.JournalLen())
}

package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Part A D07 (L2220–2228): ordinary account work retains upstream
// semantics and does not charge or change the committed registration budget.
// The limits are the existing synthetic genesis fixture, not network values.
func TestQualR50SP229OrdinaryLifecycleOnCommittedGenesis(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, 17))
	_, err := db.Commit()
	require.NoError(t, err)
	want := RegistrationResourceLimits{
		Records: limits.Records, RetainedBytes: limits.RetainedBytes,
		NewRecordsPerEpoch: limits.NewRecordsPerEpoch,
	}
	observeBudget := func(db state.AccountsAdapter) [][]byte {
		t.Helper()
		before, err := db.RootHash()
		require.NoError(t, err)
		journal := db.JournalLen()
		got, err := CommittedBudgetLimits(db)
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.NoError(t, CheckCommittedBudgetLimits(db, want))
		a, err := db.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		var values [][]byte
		for _, key := range []string{budgetLimitsKey, sp229BudgetKey, sp229ExemptKey} {
			value, _, err := a.(state.UserAccountHandler).RetrieveValue([]byte(key))
			require.NoError(t, err)
			require.NotEmpty(t, value)
			values = append(values, bytes.Clone(value))
		}
		after, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, journal, db.JournalLen())
		return values
	}
	initial := observeBudget(db)
	addr := bytes.Repeat([]byte{0x6f}, 32)
	account, err := db.LoadAccount(addr)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(20)))
	require.NoError(t, db.SaveAccount(user))
	root, err := db.Commit()
	require.NoError(t, err)
	require.Equal(t, initial, observeBudget(db))

	account, err = db.LoadAccount(addr)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(5)))
	user.IncreaseNonce(1)
	require.NoError(t, db.SaveAccount(user))
	require.NoError(t, db.RevertToSnapshot(0))
	rolledBack, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, rolledBack)
	require.Equal(t, initial, observeBudget(db))

	reopened := qualGenesisAccountsFromArgs(t, args)
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Equal(t, initial, observeBudget(reopened))
	account, err = reopened.GetExistingAccount(addr)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(20), account.(state.UserAccountHandler).GetBalance())
	require.Zero(t, account.(state.UserAccountHandler).GetNonce())
	require.Zero(t, reopened.JournalLen())
}

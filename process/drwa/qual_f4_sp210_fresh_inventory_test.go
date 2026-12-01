package drwa

import (
	"bytes"
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Enumerate the real committed system-account inventory, rather than infer
// absence from the declarations. This is a fresh native synthetic store only;
// it does not stand in for the selected deployed D16 phase observations.
func TestQualF4SP210FreshProgrammeInventory(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	emptyRoot, err := db.RootHash()
	require.NoError(t, err)
	_, err = db.GetExistingAccount(core.SystemAccountAddress)
	require.Error(t, err)
	require.Zero(t, db.JournalLen())
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, 17))
	root, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, emptyRoot, root)
	read := func(db *state.AccountsDB) map[string][]byte {
		t.Helper()
		current, err := db.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user := current.(state.UserAccountHandler)
		channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 16), ErrChan: errChan.NewErrChanWrapper()}
		require.NoError(t, user.GetAllLeaves(channels, context.Background()))
		got := make(map[string][]byte)
		for leaf := range channels.LeavesChan {
			key := string(leaf.Key())
			require.NotContains(t, got, key)
			got[key] = bytes.Clone(leaf.Value())
		}
		require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
		require.Zero(t, db.JournalLen())
		return got
	}
	got := read(db)
	wantKeys := []string{
		"ELRONDDRWA@registry@count", "ELRONDDRWA@membershipIndex@count",
		"ELRONDDRWA@scopedAdmission@budget", "ELRONDDRWA@scopedAdmission@exempt",
		"ELRONDDRWA@param@reservedManager", "ELRONDDRWA@param@budgetLimits",
		string(qualStageAKey()),
	}
	require.Len(t, got, len(wantKeys))
	for _, key := range wantKeys {
		require.Contains(t, got, key)
	}
	require.Equal(t, make([]byte, 8), got[wantKeys[0]])
	require.Equal(t, make([]byte, 8), got[wantKeys[1]])
	require.Equal(t, input[0].raw, got[wantKeys[6]])
	reopened := qualGenesisAccountsFromArgs(t, args)
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Equal(t, got, read(reopened))
	again, err := reopened.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, again)
	t.Logf("fresh synthetic root %x, committed root %x, native system account leaves %d", emptyRoot, root, len(got))
}

package state_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/dataTrieMigrator"
	"github.com/stretchr/testify/require"
)

// The reference model is a fixed ordinary inventory, not derived from trie
// readback or migration output. The two account roots migrate independently.
// This is a positive native storage model; no protected domain is addressed.
func TestQualR38SP220OrdinaryMigrationIndependentModel(t *testing.T) {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
	_, adb := getDefaultStateComponentsWithCustomEnableEpochs(flags)
	t.Cleanup(func() { require.NoError(t, adb.Close()) })
	addresses := [][]byte{bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0x44}, 32)}
	keys := [][]byte{[]byte("stock/paper"), []byte("stock/pencils"), []byte("stock/labels"),
		[]byte("DRWA@positions@TOKEN-000001"), []byte("elrondDRWA@positions@TOKEN-000001")}
	model := [][][]byte{
		{[]byte("six"), []byte("seven"), {0, 1, 0xfe}, []byte("ordinary look-alike A"), {0, 1, 0xfe}},
		{[]byte("two"), []byte("five"), {0xff, 2, 0}, []byte("ordinary look-alike B"), {0xff, 2, 0}},
	}
	for i, addr := range addresses {
		account, err := adb.LoadAccount(addr)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		for j, key := range keys {
			require.NoError(t, user.SaveKeyValue(key, model[i][j]))
		}
		require.NoError(t, adb.SaveAccount(user))
	}
	legacyRoot, err := adb.Commit()
	require.NoError(t, err)

	read := func(i int, migrated bool) []byte {
		t.Helper()
		account, err := adb.GetExistingAccount(addresses[i])
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		for j, key := range keys {
			value, _, err := user.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, model[i][j], value)
		}
		isMigrated, err := account.(state.AccountHandlerWithDataTrieMigrationStatus).IsDataTrieMigrated()
		require.NoError(t, err)
		require.Equal(t, migrated, isMigrated)
		return bytes.Clone(user.GetRootHash())
	}
	reopen := func(root []byte) {
		t.Helper()
		require.NoError(t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		actual, err := adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actual)
		require.Zero(t, adb.JournalLen())
	}
	reopen(legacyRoot)
	flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	legacyChildren := [][]byte{read(0, false), read(1, false)}

	migrate := func(i int) {
		t.Helper()
		account, err := adb.LoadAccount(addresses[i])
		require.NoError(t, err)
		// Synthetic workload budget from the existing native ordinary migration
		// test, not an adopted resource schedule or programme setting.
		migrator := dataTrieMigrator.NewDataTrieMigrator(dataTrieMigrator.ArgsNewDataTrieMigrator{
			GasProvided: 100000000,
			DataTrieGasCost: dataTrieMigrator.DataTrieGasCost{
				TrieLoadPerNode: 1, TrieStorePerNode: 1,
			},
		})
		require.NoError(t, account.(vmcommon.UserAccountHandler).AccountDataHandler().MigrateDataTrieLeaves(
			vmcommon.ArgsMigrateDataTrieLeaves{OldVersion: core.NotSpecified,
				NewVersion: core.AutoBalanceEnabled, TrieMigrator: migrator}))
		require.NoError(t, adb.SaveAccount(account))
	}
	migrate(0)
	first, err := adb.Commit()
	require.NoError(t, err)
	require.NotEqual(t, legacyRoot, first)
	reopen(first)
	firstChild := read(0, true)
	require.NotEqual(t, legacyChildren[0], firstChild)
	require.Equal(t, legacyChildren[1], read(1, false))

	migrate(1)
	second, err := adb.Commit()
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	reopen(second)
	require.Equal(t, firstChild, read(0, true))
	require.NotEqual(t, legacyChildren[1], read(1, true))
}

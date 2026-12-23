package state_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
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
	secondChild := read(1, true)
	require.NotEqual(t, legacyChildren[1], secondChild)
	// The same test is also run, read-only, against the pinned upstream tree.
	// These committed roots give an exact ordinary-storage comparison, including
	// both look-alike keys checked by read() at every migration checkpoint.
	t.Logf("SP220 ordinary upstream trace roots=%s,%s,%s children=%s,%s,%s,%s",
		hex.EncodeToString(legacyRoot), hex.EncodeToString(first), hex.EncodeToString(second),
		hex.EncodeToString(legacyChildren[0]), hex.EncodeToString(legacyChildren[1]),
		hex.EncodeToString(firstChild), hex.EncodeToString(secondChild))
}

// Run this identical native built-in case on the candidate and pinned upstream
// trees. The logged result includes gas and committed roots; every key is
// checked against the same fixed model after the commit is reopened.
func TestQualY09SP220OrdinaryBuiltInUpstreamTrace(t *testing.T) {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
	_, adb := getDefaultStateComponentsWithCustomEnableEpochs(flags)
	t.Cleanup(func() { require.NoError(t, adb.Close()) })
	address := bytes.Repeat([]byte{0x35}, 32)
	keys := [][]byte{[]byte("stock/paper"), []byte("DRWA@supply@TOKEN-000001"),
		[]byte("elrondDRWA@supply@TOKEN-000001")}
	values := [][]byte{[]byte("six"), {0, 1, 0xfe}, []byte("ordinary look-alike")}
	account, err := adb.LoadAccount(address)
	require.NoError(t, err)
	for i, key := range keys {
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, values[i]))
	}
	require.NoError(t, adb.SaveAccount(account))
	before, err := adb.Commit()
	require.NoError(t, err)
	flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	builtin, err := builtInFunctions.NewMigrateDataTrieFunc(
		vmcommon.BuiltInCost{TrieLoadPerNode: 1, TrieStorePerNode: 1}, flags, adb)
	require.NoError(t, err)
	account, err = adb.LoadAccount(address)
	require.NoError(t, err)
	output, err := builtin.ProcessBuiltinFunction(nil, account.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallValue: big.NewInt(0), GasProvided: 1000000}, RecipientAddr: address,
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, adb.SaveAccount(account))
	after, err := adb.Commit()
	require.NoError(t, err)
	require.NoError(t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder(after)))
	account, err = adb.GetExistingAccount(address)
	require.NoError(t, err)
	for i, key := range keys {
		got, _, readErr := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, readErr)
		require.Equal(t, values[i], got)
	}
	migrated, err := account.(state.AccountHandlerWithDataTrieMigrationStatus).IsDataTrieMigrated()
	require.NoError(t, err)
	require.True(t, migrated)
	t.Logf("SP220 ordinary built-in upstream trace code=%d gas=%d message=%q roots=%s,%s child=%s",
		output.ReturnCode, output.GasRemaining, output.ReturnMessage,
		hex.EncodeToString(before), hex.EncodeToString(after),
		hex.EncodeToString(account.(state.UserAccountHandler).GetRootHash()))
}

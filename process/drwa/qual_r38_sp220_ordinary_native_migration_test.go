package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Supported, successful ordinary native migration through the actual built-in.
// Both account histories preserve their independent application data.
func TestQualR38SP220OrdinaryNativeMigrationRoute(t *testing.T) {
	f := qualNativeReaderFixture(t, false, 0)
	t.Cleanup(func() { require.NoError(t, f.adb.Close()) })
	addresses := [][]byte{f.address, bytes.Repeat([]byte{2}, 32)}
	keys := [][]byte{[]byte("inventory/amount"), []byte("inventory/tag"),
		[]byte("DRWA@supply@TOKEN-000001"), []byte("elrondDRWA@supply@TOKEN-000001")}
	values := [2][4][]byte{
		{[]byte("12"), {1, 0, 255}, []byte("ordinary look-alike A"), {1, 0, 255}},
		{[]byte("24"), {2, 0, 254}, []byte("ordinary look-alike B"), {2, 0, 254}},
	}
	for i, addr := range addresses {
		account, err := f.adb.LoadAccount(addr)
		require.NoError(t, err)
		for j, key := range keys {
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, values[i][j]))
		}
		require.NoError(t, f.adb.SaveAccount(account))
	}
	base, err := f.adb.Commit()
	require.NoError(t, err)
	flags := f.args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	builtin, err := builtInFunctions.NewMigrateDataTrieFunc(vmcommon.BuiltInCost{TrieLoadPerNode: 1, TrieStorePerNode: 1}, flags, f.adb)
	require.NoError(t, err)
	check := func(root []byte, migrated int) {
		t.Helper()
		require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		for i, addr := range addresses {
			account, err := f.adb.GetExistingAccount(addr)
			require.NoError(t, err)
			for j, key := range keys {
				got, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
				require.NoError(t, err)
				require.Equal(t, values[i][j], got)
			}
			actual, err := account.(interface{ IsDataTrieMigrated() (bool, error) }).IsDataTrieMigrated()
			require.NoError(t, err)
			require.Equal(t, i < migrated, actual)
		}
		require.Zero(t, f.adb.JournalLen())
	}
	check(base, 0)
	roots := [][]byte{base}
	for i, addr := range addresses {
		account, err := f.adb.LoadAccount(addr)
		require.NoError(t, err)
		output, err := builtin.ProcessBuiltinFunction(nil, account.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
			VMInput: vmcommon.VMInput{CallValue: big.NewInt(0), GasProvided: 1000000}, RecipientAddr: addr})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		require.NoError(t, f.adb.SaveAccount(account))
		root, err := f.adb.Commit()
		require.NoError(t, err)
		require.NotEqual(t, roots[len(roots)-1], root)
		roots = append(roots, root)
		check(root, i+1)
	}
	for _, i := range []int{0, 2, 1, 2} {
		check(roots[i], i)
	}
}

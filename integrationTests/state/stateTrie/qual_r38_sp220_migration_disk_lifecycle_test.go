package stateTrie

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Actual ordinary account data-trie migration on a pruning-backed LevelDB,
// followed by fresh cache, root recreation and complete ordinary sync. This
// does not add a topology migration or a protected-state mutation interface.
func TestQualR38SP220OrdinaryMigrationDiskLifecycle(t *testing.T) {
	disk := sp220NewDisk(t)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	source, _ := sp220OpenWithFlags(t, disk, checkpoints, 1, false, flags)
	t.Cleanup(func() {
		if source != nil {
			source.close()
		}
	})
	addresses := [][]byte{bytes.Repeat([]byte{0x55}, 32), bytes.Repeat([]byte{0x66}, 32)}
	keys := [][]byte{[]byte("stock/count"), []byte("stock/label")}
	model := [2][2][]byte{{[]byte("twelve"), {0, 1, 255}}, {[]byte("twenty-four"), {0, 2, 254}}}
	for i, address := range addresses {
		for j, key := range keys {
			source.write(address, key, model[i][j])
		}
	}
	root, err := source.adb.Commit()
	require.NoError(t, err)
	roots := [][]byte{bytes.Clone(root)}
	flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	builtin, err := builtInFunctions.NewMigrateDataTrieFunc(vmcommon.BuiltInCost{TrieLoadPerNode: 1, TrieStorePerNode: 1}, flags, source.adb)
	require.NoError(t, err)
	check := func(store *sp220Store, generation int) {
		t.Helper()
		require.NoError(t, store.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[generation])))
		hash, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, roots[generation], hash)
		require.Zero(t, store.adb.JournalLen())
		for i, address := range addresses {
			a, err := store.adb.GetExistingAccount(address)
			require.NoError(t, err)
			migrated, err := a.(interface{ IsDataTrieMigrated() (bool, error) }).IsDataTrieMigrated()
			require.NoError(t, err)
			require.Equal(t, i < generation, migrated)
			for j, key := range keys {
				actual, _, err := a.(state.UserAccountHandler).RetrieveValue(key)
				require.NoError(t, err)
				require.Equal(t, model[i][j], actual)
			}
		}
	}
	check(source, 0)
	for i, address := range addresses {
		a, err := source.adb.LoadAccount(address)
		require.NoError(t, err)
		out, err := builtin.ProcessBuiltinFunction(nil, a.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
			VMInput: vmcommon.VMInput{CallValue: big.NewInt(0), GasProvided: 1000000}, RecipientAddr: address})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.NoError(t, source.adb.SaveAccount(a))
		root, err := source.adb.Commit()
		require.NoError(t, err)
		require.NotEqual(t, roots[i], root)
		roots = append(roots, bytes.Clone(root))
		check(source, i+1)
	}
	for _, g := range []int{0, 2, 1, 2} {
		check(source, g)
	}
	source.close()
	source = nil
	source, _ = sp220OpenWithFlags(t, disk, checkpoints, 1, false, flags)
	for _, g := range []int{0, 2, 1, 2} {
		check(source, g)
	}
	targetDisk := sp220NewDisk(t)
	target, _ := sp220OpenWithFlags(t, targetDisk, checkpoints, 1, false, flags)
	t.Cleanup(func() {
		if target != nil {
			target.close()
		}
	})
	marker := &sp220Marker{}
	require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccounts(roots[2], marker))
	require.True(t, marker.marked)
	check(target, 2)
	target.close()
	target = nil
	target, _ = sp220OpenWithFlags(t, targetDisk, checkpoints, 1, false, flags)
	check(target, 2)
	marker = &sp220Marker{}
	require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccountsWithDiskCheck(roots[2], marker, 1))
	require.True(t, marker.marked)
	check(target, 2)
	check(source, 2)
}

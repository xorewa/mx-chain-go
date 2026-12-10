package stateTrie

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// P20: an ordinary account migrates while the retained system account and its
// exact data trie remain unchanged. Read the committed account bytes and
// independently recreate the system data trie at every recovery boundary.
func TestQualR38SP220SystemDataTrieAcrossOrdinaryMigration(t *testing.T) {
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	disk := sp220NewDisk(t)
	source, model, err := sp220History(t, disk, checkpoints, true)
	t.Cleanup(func() {
		if source != nil {
			source.close()
		}
	})
	require.NoError(t, err)
	require.NoError(t, source.check(model))

	type identity struct {
		accountBytes []byte
		dataRoot     []byte
	}
	readIdentity := func(store *sp220Store, address []byte) identity {
		t.Helper()
		root, err := store.adb.RootHash()
		require.NoError(t, err)
		main, err := store.adb.GetTrie(root)
		require.NoError(t, err)
		raw, _, err := main.Get(address)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		account, err := store.adb.GetExistingAccount(address)
		require.NoError(t, err)
		dataRoot := account.(state.UserAccountHandler).GetRootHash()
		require.False(t, common.IsEmptyTrie(dataRoot))
		dataTrie, err := store.adb.GetTrie(dataRoot)
		require.NoError(t, err)
		actual, err := dataTrie.RootHash()
		require.NoError(t, err)
		require.Equal(t, dataRoot, actual)
		return identity{bytes.Clone(raw), bytes.Clone(dataRoot)}
	}
	system := readIdentity(source, core.SystemAccountAddress)
	ordinaryBefore := readIdentity(source, sp220Ordinary)
	require.NotEqual(t, system.dataRoot, ordinaryBefore.dataRoot)

	check := func(store *sp220Store, migrated bool) {
		t.Helper()
		require.NoError(t, store.check(model))
		root, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, model.root, root)
		require.Zero(t, store.adb.JournalLen())
		require.Equal(t, system, readIdentity(store, core.SystemAccountAddress))
		ordinary, err := store.adb.GetExistingAccount(sp220Ordinary)
		require.NoError(t, err)
		isMigrated, err := ordinary.(interface{ IsDataTrieMigrated() (bool, error) }).IsDataTrieMigrated()
		require.NoError(t, err)
		require.Equal(t, migrated, isMigrated)
	}
	require.Zero(t, source.adb.JournalLen())
	source.close()
	source = nil
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag)
	source, _ = sp220OpenWithFlags(t, disk, checkpoints, 8, true, flags)
	check(source, false)
	require.Equal(t, ordinaryBefore, readIdentity(source, sp220Ordinary))
	builtin, err := builtInFunctions.NewMigrateDataTrieFunc(vmcommon.BuiltInCost{TrieLoadPerNode: 1, TrieStorePerNode: 1}, flags, source.adb)
	require.NoError(t, err)
	account, err := source.adb.LoadAccount(sp220Ordinary)
	require.NoError(t, err)
	out, err := builtin.ProcessBuiltinFunction(nil, account.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallValue: big.NewInt(0), GasProvided: 1000000}, RecipientAddr: sp220Ordinary,
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.NoError(t, source.adb.SaveAccount(account))
	oldRoot := bytes.Clone(model.root)
	model.root, err = source.adb.Commit()
	require.NoError(t, err)
	require.NotEqual(t, oldRoot, model.root)
	checkpoints.add(model.root, model.childRoot)
	check(source, true)
	ordinaryAfter := readIdentity(source, sp220Ordinary)
	require.NotEqual(t, ordinaryBefore.dataRoot, ordinaryAfter.dataRoot)

	source.adb.CancelPrune(model.root, state.NewRoot)
	source.adb.PruneTrie(oldRoot, state.OldRoot, state.NewPruningHandler(state.EnableDataRemoval))
	source.adb.SnapshotState(model.root, 8)
	require.Eventually(t, func() bool { return !source.adb.IsSnapshotInProgress() }, 10*time.Second, time.Millisecond)
	check(source, true)
	require.Equal(t, ordinaryAfter, readIdentity(source, sp220Ordinary))
	source.close()
	source = nil
	source, _ = sp220OpenWithFlags(t, disk, checkpoints, 8, true, flags)
	check(source, true)
	require.Equal(t, ordinaryAfter, readIdentity(source, sp220Ordinary))

	targetDisk := sp220NewDisk(t)
	target, _ := sp220OpenWithFlags(t, targetDisk, checkpoints, 8, true, flags)
	t.Cleanup(func() {
		if target != nil {
			target.close()
		}
	})
	marker := &sp220Marker{}
	require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccounts(model.root, marker))
	require.True(t, marker.marked)
	check(target, true)
	require.Equal(t, ordinaryAfter, readIdentity(target, sp220Ordinary))
	target.close()
	target = nil
	target, _ = sp220OpenWithFlags(t, targetDisk, checkpoints, 8, true, flags)
	check(target, true)
	require.Equal(t, ordinaryAfter, readIdentity(target, sp220Ordinary))
	marker = &sp220Marker{}
	require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccountsWithDiskCheck(model.root, marker, 8))
	require.True(t, marker.marked)
	check(target, true)
	require.Equal(t, ordinaryAfter, readIdentity(target, sp220Ordinary))
	check(source, true)
}

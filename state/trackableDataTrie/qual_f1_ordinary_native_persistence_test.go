package trackableDataTrie_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/storage"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/trie"
)

// An unconfigured collector must report the normal constructor setup error.
func TestQualF1OrdinaryNativeTrieCollectorUnavailable(t *testing.T) {
	tracker, err := trackableDataTrie.NewTrackableDataTrie(
		[]byte("ordinary setup"), blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{},
		enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), nil,
	)
	require.ErrorIs(t, err, state.ErrNilStateAccessesCollector)
	require.Nil(t, tracker)
}

// An ordinary account data fixture using the actual storage manager, Patricia
// trie, tracker, codec and hash. Its memory-backed storage is test-only.
func TestQualF1OrdinaryNativeTriePersistence(t *testing.T) {
	for _, variant := range []struct {
		name    string
		version core.TrieNodeVersion
	}{
		{"legacy", core.NotSpecified},
		{"balanced", core.AutoBalanceEnabled},
	} {
		t.Run(variant.name, func(t *testing.T) {
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
			if variant.version == core.AutoBalanceEnabled {
				flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
			}
			hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
			args := storage.GetStorageManagerArgs()
			args.Hasher, args.Marshalizer = hasher, codec
			manager, err := trie.NewTrieStorageManager(args)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			mainTrie, err := trie.NewTrie(manager, codec, hasher, flags, 5)
			require.NoError(t, err)
			address := []byte("ordinary notebook account")
			collector := &stateMock.StateAccessesCollectorStub{}
			writer, err := trackableDataTrie.NewTrackableDataTrie(address, hasher, codec, flags, collector)
			require.NoError(t, err)
			a, b, absent := []byte("notebook/title"), []byte("notebook/page"), []byte("notebook/blank")
			require.False(t, writer.HasDirtyDataKey(a))
			require.NoError(t, writer.SaveKeyValue(a, []byte("draft")))
			require.NoError(t, writer.SaveKeyValue(b, []byte("first page")))
			require.NoError(t, writer.SaveKeyValue(a, []byte("published")))
			require.True(t, writer.HasDirtyDataKey(a))
			require.True(t, writer.HasDirtyDataKey(b))
			require.False(t, writer.HasDirtyDataKey(absent))
			pending, _, err := writer.RetrieveValue(a)
			require.NoError(t, err)
			require.Equal(t, []byte("published"), pending)
			changes, _, err := writer.SaveDirtyData(mainTrie)
			require.NoError(t, err)
			require.Equal(t, []*stateChange.DataTrieChange{
				{Type: stateChange.Write, Key: a, Val: []byte("published"), Version: uint32(variant.version)},
				{Type: stateChange.Write, Key: b, Val: []byte("first page"), Version: uint32(variant.version)},
			}, changes)
			require.False(t, writer.HasDirtyDataKey(a))
			child, ok := writer.DataTrie().(common.Trie)
			require.True(t, ok)
			require.NoError(t, child.Commit())
			firstRoot, err := child.RootHash()
			require.NoError(t, err)

			reopened, err := mainTrie.Recreate(holders.NewDefaultRootHashesHolder(firstRoot))
			require.NoError(t, err)
			reader, err := trackableDataTrie.NewTrackableDataTrie(address, hasher, codec, flags, collector)
			require.NoError(t, err)
			reader.SetDataTrie(reopened)
			gotA, _, err := reader.RetrieveValue(a)
			require.NoError(t, err)
			require.Equal(t, []byte("published"), gotA)
			gotB, _, err := reader.RetrieveValue(b)
			require.NoError(t, err)
			require.Equal(t, []byte("first page"), gotB)
			missing, _, err := reader.RetrieveValue(absent)
			require.NoError(t, err)
			require.Empty(t, missing)

			require.NoError(t, reader.SaveKeyValue(b, nil))
			require.True(t, reader.HasDirtyDataKey(b))
			require.NoError(t, reader.SaveKeyValue(a, []byte("published")))
			require.True(t, reader.HasDirtyDataKey(a))
			changes, _, err = reader.SaveDirtyData(mainTrie)
			require.NoError(t, err)
			require.Equal(t, []*stateChange.DataTrieChange{
				{Type: stateChange.Write, Key: b, Val: []byte("first page"), Version: uint32(variant.version), Operation: uint32(stateChange.Delete)},
				{Type: stateChange.Write, Key: a, Val: []byte("published"), Version: uint32(variant.version)},
			}, changes)
			require.False(t, reader.HasDirtyDataKey(b))
			require.NoError(t, reopened.Commit())
			secondRoot, err := reopened.RootHash()
			require.NoError(t, err)
			require.NotEqual(t, firstRoot, secondRoot)
			finalTrie, err := mainTrie.Recreate(holders.NewDefaultRootHashesHolder(secondRoot))
			require.NoError(t, err)
			reader.SetDataTrie(finalTrie)
			gotA, _, err = reader.RetrieveValue(a)
			require.NoError(t, err)
			require.Equal(t, []byte("published"), gotA)
			gotB, _, err = reader.RetrieveValue(b)
			require.NoError(t, err)
			require.Empty(t, gotB)
			changes, previous, err := reader.SaveDirtyData(mainTrie)
			require.NoError(t, err)
			require.Empty(t, changes)
			require.Empty(t, previous)
			unchanged, err := finalTrie.RootHash()
			require.NoError(t, err)
			require.Equal(t, secondRoot, unchanged)
		})
	}
}

// The native collector traverses the persisted ordinary legacy leaves; the
// fixture queue only records those actual leaves, without supplying any itself.
func TestQualF1OrdinaryNativeTrieMigration(t *testing.T) {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	args := storage.GetStorageManagerArgs()
	args.Hasher, args.Marshalizer = hasher, codec
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	mainTrie, err := trie.NewTrie(manager, codec, hasher, flags, 5)
	require.NoError(t, err)
	address := []byte("ordinary stationery account")
	collector := &stateMock.StateAccessesCollectorStub{}
	writer, err := trackableDataTrie.NewTrackableDataTrie(address, hasher, codec, flags, collector)
	require.NoError(t, err)
	keyA, keyB := []byte("inventory/pencils"), []byte("inventory/paper")
	valueA, valueB := []byte("three"), []byte("five")
	require.NoError(t, writer.SaveKeyValue(keyA, valueA))
	require.NoError(t, writer.SaveKeyValue(keyB, valueB))
	_, _, err = writer.SaveDirtyData(mainTrie)
	require.NoError(t, err)
	child, ok := writer.DataTrie().(common.Trie)
	require.True(t, ok)
	require.NoError(t, child.Commit())
	oldRoot, err := child.RootHash()
	require.NoError(t, err)

	flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	legacy, err := mainTrie.Recreate(holders.NewDefaultRootHashesHolder(oldRoot))
	require.NoError(t, err)
	reader, err := trackableDataTrie.NewTrackableDataTrie(address, hasher, codec, flags, collector)
	require.NoError(t, err)
	reader.SetDataTrie(legacy)
	var queued []core.TrieData
	migrator := &trieMock.DataTrieMigratorStub{
		AddLeafToMigrationQueueCalled: func(leaf core.TrieData, version core.TrieNodeVersion) (bool, error) {
			require.Equal(t, core.AutoBalanceEnabled, version)
			require.Equal(t, core.NotSpecified, leaf.Version)
			queued = append(queued, core.TrieData{Key: bytes.Clone(leaf.Key), Value: bytes.Clone(leaf.Value), Version: leaf.Version})
			return true, nil
		},
		GetLeavesToBeMigratedCalled: func() []core.TrieData { return queued },
	}
	require.NoError(t, reader.MigrateDataTrieLeaves(vmcommon.ArgsMigrateDataTrieLeaves{
		OldVersion: core.NotSpecified, NewVersion: core.AutoBalanceEnabled, TrieMigrator: migrator,
	}))
	require.Len(t, queued, 2)
	require.True(t, reader.HasDirtyDataKey(keyA))
	require.True(t, reader.HasDirtyDataKey(keyB))
	changes, _, err := reader.SaveDirtyData(mainTrie)
	require.NoError(t, err)
	require.Len(t, changes, 4)
	require.ElementsMatch(t, []*stateChange.DataTrieChange{
		{Type: stateChange.Write, Key: keyA, Val: valueA, Version: uint32(core.AutoBalanceEnabled)},
		{Type: stateChange.Write, Key: keyB, Val: valueB, Version: uint32(core.AutoBalanceEnabled)},
	}, changes[:2])
	require.Equal(t, []*stateChange.DataTrieChange{
		{Type: stateChange.Write, Key: keyB, Val: valueB, Version: uint32(core.NotSpecified), Operation: uint32(stateChange.Delete)},
		{Type: stateChange.Write, Key: keyA, Val: valueA, Version: uint32(core.NotSpecified), Operation: uint32(stateChange.Delete)},
	}, changes[2:])
	require.False(t, reader.HasDirtyDataKey(keyA))
	require.False(t, reader.HasDirtyDataKey(keyB))
	require.NoError(t, legacy.Commit())
	newRoot, err := legacy.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, oldRoot, newRoot)
	finalTrie, err := mainTrie.Recreate(holders.NewDefaultRootHashesHolder(newRoot))
	require.NoError(t, err)
	reader.SetDataTrie(finalTrie)
	gotA, _, err := reader.RetrieveValue(keyA)
	require.NoError(t, err)
	require.Equal(t, valueA, gotA)
	gotB, _, err := reader.RetrieveValue(keyB)
	require.NoError(t, err)
	require.Equal(t, valueB, gotB)
	migrated, err := finalTrie.IsMigratedToLatestVersion()
	require.NoError(t, err)
	require.True(t, migrated)
}

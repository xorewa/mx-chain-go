package pruning_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestX10WriterStorerRetainsNativeOpenFailures(t *testing.T) {
	for _, archive := range []bool{false, true} {
		t.Run(fmt.Sprintf("archive=%t", archive), func(t *testing.T) {
			args := getDefaultArgs()
			openErr := errors.New("execution-results epoch cannot be opened")
			args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(_ string) (storage.Persister, error) {
				return nil, openErr
			}}
			writer, err := pruning.NewDRWAWriterStorer(args, archive, 2)
			require.ErrorIs(t, err, openErr)
			require.Nil(t, writer)
		})
	}
}

func TestX10WriterReadbackSupportsNativeLevelDB(t *testing.T) {
	args := x10DiskWriterArgs(t, t.TempDir(), 1)
	args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
		return database.NewLevelDB(path, 30, 1, 10, 0)
	}}
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	key, value := []byte("writer"), []byte("persisted by LevelDB")
	require.NoError(t, writer.PutInEpoch(key, value, 0))
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): value}))
}

func TestX10EpochWriterReadbackDoesNotUseSharedKeyCache(t *testing.T) {
	args := x10DiskWriterArgs(t, t.TempDir(), 1)
	var handler epochStart.ActionHandler
	args.Notifier = &mock.EpochStartNotifierStub{RegisterHandlerCalled: func(action epochStart.ActionHandler) { handler = action }}
	ps, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ps.Close()) })
	key := []byte("writer")
	original, later := []byte("epoch-zero"), []byte("epoch-one")
	initial, _ := ps.EpochStorageRevision()
	require.NoError(t, ps.PutInEpoch(key, original, 0))
	before, _ := ps.EpochStorageRevision()
	require.Equal(t, initial, before, "append-only writes preserve prior read proofs")
	handler.EpochStartAction(&block.MetaBlock{Epoch: 1})
	rotated, _ := ps.EpochStorageRevision()
	require.Greater(t, rotated, before)
	require.NoError(t, ps.PutInEpoch(key, later, 1))
	got, err := ps.GetFromEpoch(key, 0)
	require.NoError(t, err)
	require.Equal(t, later, got, "the native cache retains ordinary upstream lookup semantics")
	require.NoError(t, ps.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): original}),
		"the protected read-back uses the exact writer epoch")
	require.NoError(t, ps.RemoveFromAllActiveEpochs(key))
	removed, _ := ps.EpochStorageRevision()
	require.Greater(t, removed, rotated)
	require.ErrorIs(t, ps.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): original}), storage.ErrKeyNotFound)
}

func TestX10UnprunedWriterReadbackUsesTheOriginalStore(t *testing.T) {
	args := x10DiskWriterArgs(t, t.TempDir(), 1)
	args.PruningEnabled = false
	ps, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ps.Close()) })
	key, value := []byte("writer"), []byte("unpruned")
	require.NoError(t, ps.PutInEpoch(key, value, 1))
	ps.ClearCache()
	require.NoError(t, ps.VerifyPersistedWriterBatch(1, map[string][]byte{string(key): value}))
}

func x10DiskWriterArgs(t *testing.T, dir string, batch int) pruning.StorerArgs {
	t.Helper()
	args := getDefaultArgs()
	args.PathManager = &testscommon.PathManagerStub{
		PathForEpochCalled: func(_ string, epoch uint32, _ string) string {
			return filepath.Join(dir, fmt.Sprint(epoch))
		},
	}
	args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
		return database.NewSerialDB(path, 30, batch, 10, 0)
	}}
	return args
}

func TestX10BufferedWriterCannotSatisfyAPersistedRead(t *testing.T) {
	dir := t.TempDir()
	args := x10DiskWriterArgs(t, dir, 100)
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	key, raw := []byte("buffered-writer"), []byte("expected bytes")
	require.NoError(t, writer.PutInEpoch(key, raw, 0))
	ordinary, err := writer.GetFromEpoch(key, 0)
	require.NoError(t, err)
	require.Equal(t, raw, ordinary)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw}), storage.ErrKeyNotFound)
	require.NoError(t, writer.Close())
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw}), storage.ErrKeyNotFound)

	reopened, err := pruning.NewDRWAWriterStorer(x10DiskWriterArgs(t, dir, 100), false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	require.NoError(t, reopened.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw}))
	require.ErrorIs(t, reopened.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): []byte("different bytes")}), storage.ErrKeyNotFound)
}

func TestX10WriterWithoutDurableViewRefusesEvidence(t *testing.T) {
	writer, err := pruning.NewDRWAWriterStorer(getDefaultArgs(), false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	key, raw := []byte("memory-only-writer"), []byte("value")
	require.NoError(t, writer.PutInEpoch(key, raw, 0))
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): raw}), storage.ErrKeyNotFound)
}

func TestX10WriterExplicitRemovalAndDestroyFenceReuse(t *testing.T) {
	writer, err := pruning.NewDRWAWriterStorer(x10DiskWriterArgs(t, t.TempDir(), 1), false, 0)
	require.NoError(t, err)
	key, raw, successor := []byte("first"), []byte("persisted"), []byte("second")
	require.NoError(t, writer.PutInEpoch(key, raw, 0))
	require.NoError(t, writer.PutInEpoch(successor, raw, 0))
	expected := map[string][]byte{string(key): raw}
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, expected))
	revision, _ := writer.EpochStorageRevision()
	require.NoError(t, writer.Remove(key))
	removed, _ := writer.EpochStorageRevision()
	require.Greater(t, removed, revision)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound)
	require.NoError(t, writer.PutInEpoch(key, raw, 0))
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, expected))
	require.NoError(t, writer.DestroyUnit())
	destroyed, _ := writer.EpochStorageRevision()
	require.Greater(t, destroyed, removed)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound)
}

func TestX10WriterRemovalWithoutActivePersistersInvalidatesProof(t *testing.T) {
	ps, err := pruning.NewDRWAWriterStorer(getDefaultArgs(), false, 0)
	require.NoError(t, err)
	require.NoError(t, ps.Close())
	ps.ClearNativePersisters()

	before, _ := ps.EpochStorageRevision()
	require.NoError(t, ps.RemoveFromCurrentEpoch([]byte("writer")))
	after, _ := ps.EpochStorageRevision()
	require.Greater(t, after, before)
}

func TestX10FullHistoryWriterReadbackRespectsNativeCleanup(t *testing.T) {
	for _, clean := range []bool{false, true} {
		t.Run(fmt.Sprintf("cleanup=%t", clean), func(t *testing.T) {
			dir := t.TempDir()
			args := getDefaultArgs()
			args.EpochsData.StartingEpoch = 20
			args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
			args.OldDataCleanerProvider = &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return clean }}
			args.PathManager = &testscommon.PathManagerStub{
				PathForEpochCalled: func(_ string, epoch uint32, _ string) string {
					return filepath.Join(dir, fmt.Sprint(epoch))
				},
			}
			pf, err := factory.NewPersisterFactory(config.DBConfig{
				Type: "LvlDBSerial", MaxBatchSize: 10, MaxOpenFiles: 10, BatchDelaySeconds: 1,
			})
			require.NoError(t, err)
			args.PersisterFactory = pf
			db, err := pf.Create(filepath.Join(dir, "5"))
			require.NoError(t, err)
			key, value := []byte("writer"), []byte("archived")
			require.NoError(t, db.Put(key, value))
			require.NoError(t, db.Close())
			ps, err := pruning.NewDRWAWriterStorer(args, true, 2)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ps.Close()) })
			_, allowsRetiredEpochs := ps.EpochStorageRevision()
			require.Equal(t, !clean, allowsRetiredEpochs)
			require.NotContains(t, ps.NativePersistersEpochs(), uint32(5))
			err = ps.VerifyPersistedWriterBatch(5, map[string][]byte{string(key): value})
			if clean {
				require.Error(t, err, "the old directory is outside the native cleanup horizon")
				return
			}
			require.NoError(t, err)
			err = ps.VerifyPersistedWriterBatch(4, map[string][]byte{string(key): value})
			require.Error(t, err, "no adjacent-epoch fallback for a protected writer")
		})
	}
}

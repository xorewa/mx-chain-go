package pruning_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// c23DiskFactory opens LevelDB under dir/<epoch>; c23 tests write a committed
// record into dir/<epoch> before the writer starts.
func c23DiskFactory(t *testing.T, dir string, records map[uint32]map[string][]byte) pruning.DbFactoryHandler {
	t.Helper()
	pf, err := factory.NewPersisterFactory(config.DBConfig{
		Type: "LvlDBSerial", MaxBatchSize: 10, MaxOpenFiles: 10, BatchDelaySeconds: 1,
	})
	require.NoError(t, err)
	for epoch, batch := range records {
		db, createErr := pf.Create(filepath.Join(dir, fmt.Sprint(epoch)))
		require.NoError(t, createErr)
		for key, raw := range batch {
			require.NoError(t, db.Put([]byte(key), raw))
		}
		require.NoError(t, db.Close())
	}
	return pf
}

func c23EpochPathArgs(dir string, starting, keep, active uint32) pruning.StorerArgs {
	args := getDefaultArgs()
	args.EpochsData.StartingEpoch = starting
	args.EpochsData.NumOfEpochsToKeep = keep
	args.EpochsData.NumOfActivePersisters = active
	args.PersistersTracker = pruning.NewPersistersTracker(args.EpochsData)
	args.PathManager = &testscommon.PathManagerStub{
		PathForEpochCalled: func(_ string, epoch uint32, _ string) string {
			return filepath.Join(dir, fmt.Sprint(epoch))
		},
	}
	return args
}

// C30 audit of 28936f43219, L-2 (mutant W7): a kept, closed epoch persister
// of the writer that cannot be reopened is this node's store fault. The batch
// stays unproven (storage.ErrKeyNotFound), carries storage.ErrPersisterAccess
// and the open error, and is never read as an absent epoch. The open error
// text says "not found" on purpose: storage.IsNotFoundInStorageErr alone
// would read it as absent history.
func TestC23WriterEpochReopenFailureIsAccessFault(t *testing.T) {
	dir := t.TempDir()
	key, raw := "writer", []byte("committed in epoch 1")
	disk := c23DiskFactory(t, dir, map[uint32]map[string][]byte{1: {key: raw}})
	openErr := errors.New("epoch 1 persister directory not found")
	var failReopen atomic.Bool
	args := c23EpochPathArgs(dir, 2, 3, 1)
	args.PersisterFactory = &mock.PersisterFactoryStub{
		CreateCalled: func(path string) (storage.Persister, error) {
			if failReopen.Load() && path == filepath.Join(dir, "1") {
				return nil, openErr
			}
			return disk.Create(path)
		},
	}
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	require.Contains(t, writer.NativePersistersEpochs(), uint32(1), "epoch 1 is kept, closed, in the native map")

	expected := map[string][]byte{key: raw}
	require.NoError(t, writer.VerifyPersistedWriterBatch(1, expected), "the kept epoch reopens and proves its record")

	failReopen.Store(true)
	err = writer.VerifyPersistedWriterBatch(1, expected)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.ErrorIs(t, err, storage.ErrPersisterAccess, "an open failure is this node's store fault")
	require.ErrorIs(t, err, openErr)
	require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
	require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
}

// C30 audit of 28936f43219, L-3 (mutant W10): on a full-history (archive)
// writer, every unproven batch is storage.ErrKeyNotFound. An epoch the
// archive does not hold is absent history (storage.ErrPersisterNotFoundForEpoch),
// a failed archive probe is this node's store fault (storage.ErrPersisterAccess).
func TestC23ArchiveWriterUnprovenBatchIsKeyNotFound(t *testing.T) {
	dir := t.TempDir()
	key, raw := "writer", []byte("archived in epoch 5")
	disk := c23DiskFactory(t, dir, map[uint32]map[string][]byte{5: {key: raw}})
	probeErr := errors.New("archive directory probe failed")
	var failProbe atomic.Bool
	args := c23EpochPathArgs(dir, 20, 2, 2)
	args.OldDataCleanerProvider = &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return false }}
	args.PersisterFactory = &mock.PersisterFactoryStub{
		CreateCalled: disk.Create,
		PersisterExistsCalled: func(path string) (bool, error) {
			if failProbe.Load() {
				return false, probeErr
			}
			return disk.PersisterExists(path)
		},
	}
	writer, err := pruning.NewDRWAWriterStorer(args, true, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	_, retired := writer.EpochStorageRevision()
	require.True(t, retired, "the archive writer reads retired epochs")
	require.NotContains(t, writer.NativePersistersEpochs(), uint32(5))
	require.NoError(t, writer.VerifyPersistedWriterBatch(5, map[string][]byte{key: raw}), "the archive proves its record")

	err = writer.VerifyPersistedWriterBatch(4, map[string][]byte{key: raw})
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "an unproven batch")
	require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch, "an epoch the archive does not hold is absent history")
	require.NotErrorIs(t, err, storage.ErrPersisterAccess)

	failProbe.Store(true)
	err = writer.VerifyPersistedWriterBatch(3, map[string][]byte{key: raw})
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "an unproven batch")
	require.ErrorIs(t, err, storage.ErrPersisterAccess, "a failed archive probe is this node's store fault")
	require.ErrorIs(t, err, probeErr)
	require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
}

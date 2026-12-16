package factory

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualX31ReplayArchiveRealFactoryLifecycle(t *testing.T) {
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = true
	args.DRWAReplayHashSize = sha256.Size
	args.Config.StoragePruning.NumActivePersisters = 4
	args.Config.StoragePruning.AccountsTrieCleanOldEpochsData = true
	args.Config.DbLookupExtensions.Enabled = false
	var handlers []epochStart.ActionHandler
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{
		RegisterHandlerCalled: func(handler epochStart.ActionHandler) {
			handlers = append(handlers, handler)
		},
	}
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.NoError(t, err)
	archive := service.(*replayHistoryService)
	empty, err := archive.D16OriginalReplayHistoryEmpty()
	require.NoError(t, err)
	require.True(t, empty, "an original empty archive is observed by its own owner")
	closed := false
	t.Cleanup(func() {
		if !closed {
			require.NoError(t, service.CloseAll())
		}
	})

	const unit = dataRetriever.MetaBlockUnit
	const nonceUnit = dataRetriever.MetaHdrNonceHashDataUnit
	storer, err := service.GetStorer(unit)
	require.NoError(t, err)
	pendingPayload := []byte("unpublished DRWA replay record")
	pendingHash := sha256.Sum256(pendingPayload)
	require.NoError(t, archive.history.Put(replayPendingLiveKey(unit, pendingHash[:]), pendingPayload, nil))
	empty, err = archive.D16OriginalReplayHistoryEmpty()
	require.NoError(t, err)
	require.False(t, empty, "a staged key is pending work")
	_, err = ReadDRWAReplayRecord(service, unit, pendingHash[:])
	require.ErrorIs(t, err, leveldb.ErrNotFound, "a staged write is not committed history")
	require.NoError(t, archive.history.Delete(replayPendingLiveKey(unit, pendingHash[:]), nil))
	empty, err = archive.D16OriginalReplayHistoryEmpty()
	require.NoError(t, err)
	require.True(t, empty)
	resultStorer, err := service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	nonceStorer, err := service.GetStorer(nonceUnit)
	require.NoError(t, err)
	payload := []byte("epoch-written replay record")
	hash := sha256.Sum256(payload)
	require.NoError(t, storer.PutInEpoch(hash[:], payload, 0))
	empty, err = archive.D16OriginalReplayHistoryEmpty()
	require.NoError(t, err)
	require.False(t, empty, "a committed replay key is not a fresh archive")
	resultPayload := []byte("epoch-written execution result")
	resultHash := sha256.Sum256(resultPayload)
	require.NoError(t, resultStorer.PutInEpoch(resultHash[:], resultPayload, 0))
	for epoch := uint32(1); epoch <= 5; epoch++ {
		for _, handler := range handlers {
			handler.EpochStartAction(&block.MetaBlock{Epoch: epoch})
		}
	}
	storer.ClearCache()
	retrieved, err := storer.Get(hash[:])
	require.NoError(t, err)
	require.Equal(t, payload, retrieved)
	require.NoDirExists(t, args.PathManager.PathForEpoch("0", 0, args.Config.MetaBlockStorage.DB.FilePath))
	archived, err := ReadDRWAReplayRecord(service, unit, hash[:])
	require.NoError(t, err)
	require.Equal(t, payload, archived)
	archivedResult, err := ReadDRWAReplayRecord(service, dataRetriever.ExecutionResultsUnit, resultHash[:])
	require.NoError(t, err)
	require.Equal(t, resultPayload, archivedResult)
	_, err = ReadDRWAReplayRecord(service, dataRetriever.BootstrapUnit, hash[:])
	require.Error(t, err, "ordinary native units cannot impersonate the replay archive")

	nonces := [][]byte{{0, 0, 0, 0, 0, 0, 0, 10}, {0, 0, 0, 0, 0, 0, 0, 11}}
	require.NoError(t, SaveDRWAReplayRecords(service, []DRWAReplayRecord{
		{Unit: nonceUnit, Key: nonces[0], Data: hash[:]},
		{Unit: nonceUnit, Key: nonces[1], Data: hash[:]},
	}, 10, hash[:]))
	boot, err := service.GetStorer(dataRetriever.BootstrapUnit)
	require.NoError(t, err)
	snapshot, err := (&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: hash[:]}}).Marshal()
	require.NoError(t, err)
	require.NoError(t, boot.Put([]byte("10"), snapshot))
	require.NoError(t, CommitDRWAReplayRecords(service, 10, hash[:]))
	retrieved, err = nonceStorer.SearchFirst(nonces[0])
	require.NoError(t, err)
	require.Equal(t, hash[:], retrieved)
	retrieved, err = nonceStorer.Get(nonces[1])
	require.NoError(t, err)
	require.Equal(t, hash[:], retrieved)
	nativeHash := sha256.Sum256([]byte("native canonical hash"))
	require.NoError(t, nonceStorer.Put(nonces[0], nativeHash[:]))
	retrieved, err = nonceStorer.Get(nonces[0])
	require.NoError(t, err)
	require.Equal(t, nativeHash[:], retrieved)
	require.NoError(t, nonceStorer.Remove(nonces[0]))
	require.NoError(t, nonceStorer.RemoveFromCurrentEpoch(nonces[1]))
	for _, nonce := range nonces {
		_, err = nonceStorer.SearchFirst(nonce)
		require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
	}

	require.NoError(t, service.CloseAll())
	closed = true
	args.CurrentEpoch = 5
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{}
	factory, err = NewStorageServiceFactory(args)
	require.NoError(t, err)
	reopened, err := factory.CreateForShard()
	require.NoError(t, err)
	empty, err = reopened.(*replayHistoryService).D16OriginalReplayHistoryEmpty()
	require.NoError(t, err)
	require.False(t, empty, "restart retains the archive's nonempty inventory")
	retrieved, err = reopened.Get(unit, hash[:])
	require.NoError(t, err)
	require.Equal(t, payload, retrieved)
	archived, err = ReadDRWAReplayRecord(reopened, unit, hash[:])
	require.NoError(t, err)
	require.Equal(t, payload, archived)
	archivedResult, err = ReadDRWAReplayRecord(reopened, dataRetriever.ExecutionResultsUnit, resultHash[:])
	require.NoError(t, err)
	require.Equal(t, resultPayload, archivedResult)
	foreign := sha256.Sum256([]byte("foreign absent history"))
	_, err = ReadDRWAReplayRecord(reopened, unit, foreign[:])
	require.Error(t, err)
	require.NoError(t, reopened.Destroy())
	require.NoDirExists(t, args.PathManager.PathForStatic("all", drwaReplayHistoryDirectory))
	_, err = reopened.(*replayHistoryService).D16OriginalReplayHistoryEmpty()
	require.ErrorIs(t, err, leveldb.ErrClosed)
}

func TestQualD16ReplayArchiveAbsentOwnerCannotAttestEmpty(t *testing.T) {
	var absent *replayHistoryService
	empty, err := absent.D16OriginalReplayHistoryEmpty()
	require.False(t, empty)
	require.ErrorContains(t, err, "unavailable")
	empty, err = (&replayHistoryService{}).D16OriginalReplayHistoryEmpty()
	require.False(t, empty)
	require.ErrorContains(t, err, "unavailable")
}

func TestQualX31ReplayArchiveFailedDurabilityLeavesNativeRecordUnpublished(t *testing.T) {
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = true
	args.DRWAReplayHashSize = sha256.Size
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.NoError(t, err)
	archive := service.(*replayHistoryService)
	t.Cleanup(func() { require.NoError(t, archive.ChainStorer.CloseAll()) })

	const unit = dataRetriever.MetaBlockUnit
	storer, err := archive.GetStorer(unit)
	require.NoError(t, err)
	wrapped := storer.(*replayHistoryStorer)
	require.NoError(t, archive.history.Close())
	for _, write := range []func([]byte, []byte) error{
		wrapped.Put,
		func(key, data []byte) error { return wrapped.PutInEpoch(key, data, 0) },
	} {
		payload := []byte("failed archive write")
		hash := sha256.Sum256(payload)
		err = write(hash[:], payload)
		require.ErrorIs(t, err, leveldb.ErrClosed)
		_, err = wrapped.Storer.Get(hash[:])
		require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
		_, err = wrapped.Get(hash[:])
		require.ErrorIs(t, err, leveldb.ErrClosed)
	}
	nonceStore, err := archive.GetStorer(dataRetriever.MetaHdrNonceHashDataUnit)
	require.NoError(t, err)
	key := []byte{0, 0, 0, 0, 0, 0, 0, 99}
	require.ErrorIs(t, nonceStore.Remove(key), leveldb.ErrClosed)
	require.ErrorIs(t, nonceStore.RemoveFromCurrentEpoch(key), leveldb.ErrClosed)
}

func TestQualX31ReplayArchiveFactoryFailsClosedOnMissingDependencies(t *testing.T) {
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = true
	factory, err := NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err := factory.CreateForShard()
	require.ErrorContains(t, err, "missing DRWA replay hash size")
	require.Nil(t, service)

	args.DRWAReplayHashSize = sha256.Size
	factory, err = NewStorageServiceFactory(args)
	require.NoError(t, err)
	path := args.PathManager.PathForStatic("all", drwaReplayHistoryDirectory)
	locked, err := leveldb.OpenFile(path, nil)
	require.NoError(t, err)
	service, err = factory.CreateForShard()
	require.ErrorContains(t, err, "open DRWA replay history")
	require.Nil(t, service)
	require.NoError(t, locked.Close())

	ordinary := dataRetriever.NewChainStorer()
	require.ErrorContains(t, SaveDRWAReplayRecords(ordinary, nil, 0, nil), "DRWA replay history storage unavailable")
	_, err = ReadDRWAReplayRecord(ordinary, dataRetriever.MetaBlockUnit, make([]byte, sha256.Size))
	require.Error(t, err, "an ordinary storage service cannot supply INITIAL replay history")
	service, err = factory.attachDRWAReplayHistory(ordinary)
	require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
	require.Nil(t, service)

	args.CaptureOriginalStorageOwnership = true
	factory, err = NewStorageServiceFactory(args)
	require.NoError(t, err)
	service, err = factory.CreateForShard()
	require.NoError(t, err)
	defer func() { require.NoError(t, service.CloseAll()) }()
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.MetaHdrNonceHashDataUnit} {
		storer, getErr := service.GetStorer(unit)
		require.NoError(t, getErr)
		require.Contains(t, factory.originalStorageOrigins.placements, storer)
	}
}

package factory

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

// The physical native epoch-zero directory is removed before either service
// reopens. Each native lookup is then compared with the same key's DRWA copy.
func TestQualX59RetainedUnitsAfterNativePruneAndReopen(t *testing.T) {
	args := createMockArgument(t)
	args.RetainDRWAReplayHistory = true
	args.DRWAReplayHashSize = sha256.Size
	args.Config.StoragePruning.NumActivePersisters = 4
	args.Config.StoragePruning.NumEpochsToKeep = 4
	args.Config.StoragePruning.AccountsTrieCleanOldEpochsData = true
	args.Config.DbLookupExtensions.Enabled = false
	var handlers []epochStart.ActionHandler
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{RegisterHandlerCalled: func(handler epochStart.ActionHandler) {
		handlers = append(handlers, handler)
	}}
	open := func() dataRetriever.StorageService {
		factory, err := NewStorageServiceFactory(args)
		require.NoError(t, err)
		service, err := factory.CreateForShard()
		require.NoError(t, err)
		return service
	}
	service := open()
	units := []dataRetriever.UnitType{
		dataRetriever.MetaBlockUnit,
		dataRetriever.BlockHeaderUnit,
		dataRetriever.ProofsUnit,
		dataRetriever.MiniBlockUnit,
		dataRetriever.UnsignedTransactionUnit,
		dataRetriever.TransactionUnit,
		dataRetriever.RewardTransactionUnit,
	}
	type record struct {
		unit dataRetriever.UnitType
		key  []byte
		data []byte
	}
	records := make([]record, 0, len(units))
	for _, unit := range units {
		payload := []byte(fmt.Sprintf("native epoch-zero unit %d", unit))
		hash := sha256.Sum256(payload)
		storer, err := service.GetStorer(unit)
		require.NoError(t, err)
		require.NoError(t, storer.PutInEpoch(hash[:], payload, 0))
		records = append(records, record{unit: unit, key: hash[:], data: payload})
	}
	const nonceUnit = dataRetriever.MetaHdrNonceHashDataUnit
	nonceKey := []byte{0, 0, 0, 0, 0, 0, 0, 71}
	nativeNonceKey := []byte{0, 0, 0, 0, 0, 0, 0, 72}
	anchorHash := records[0].key
	nonceStorer, err := service.GetStorer(nonceUnit)
	require.NoError(t, err)
	require.NoError(t, nonceStorer.Put(nativeNonceKey, anchorHash))
	require.NoError(t, SaveDRWAReplayRecords(service, []DRWAReplayRecord{
		{Unit: nonceUnit, Key: nonceKey, Data: anchorHash},
	}, 71, anchorHash))
	boot, err := service.GetStorer(dataRetriever.BootstrapUnit)
	require.NoError(t, err)
	snapshot, err := (&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Hash: anchorHash}}).Marshal()
	require.NoError(t, err)
	require.NoError(t, boot.Put([]byte("71"), snapshot))
	oldRegistryKey := append([]byte(common.NodesCoordinatorRegistryKeyPrefix), []byte("old")...)
	require.NoError(t, boot.Put(oldRegistryKey, []byte("old native registry")))
	require.NoError(t, CommitDRWAReplayRecords(service, 71, anchorHash))

	sort.SliceStable(handlers, func(i, j int) bool { return handlers[i].NotifyOrder() < handlers[j].NotifyOrder() })
	for epoch := uint32(1); epoch <= 5; epoch++ {
		for _, handler := range handlers {
			handler.EpochStartAction(&block.MetaBlock{Epoch: epoch, Nonce: uint64(epoch + 1)})
		}
		service.SetEpochForPutOperation(epoch)
	}
	latestRegistryKey := append([]byte(common.NodesCoordinatorRegistryKeyPrefix), []byte("latest")...)
	latestRegistry := []byte("latest native registry with old installed sets")
	require.NoError(t, boot.Put(latestRegistryKey, latestRegistry))
	require.NoError(t, service.CloseAll())
	require.NoDirExists(t, args.PathManager.PathForEpoch("0", 0, args.Config.MetaBlockStorage.DB.FilePath))
	args.CurrentEpoch = 5
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{}
	args.RetainDRWAReplayHistory = false
	native := open()
	for _, item := range records {
		_, getErr := native.Get(item.unit, item.key)
		require.True(t, storage.IsNotFoundInStorageErr(getErr), "unit %s native lookup after pruning: %v", item.unit, getErr)
	}
	_, err = native.Get(nonceUnit, nonceKey)
	require.True(t, storage.IsNotFoundInStorageErr(err), "native nonce alias after pruning: %v", err)
	nativeAlias, err := native.Get(nonceUnit, nativeNonceKey)
	require.NoError(t, err)
	require.Equal(t, anchorHash, nativeAlias)
	_, err = native.Get(dataRetriever.BootstrapUnit, oldRegistryKey)
	require.True(t, storage.IsNotFoundInStorageErr(err), "old native registry after pruning: %v", err)
	gotRegistry, err := native.Get(dataRetriever.BootstrapUnit, latestRegistryKey)
	require.NoError(t, err)
	require.Equal(t, latestRegistry, gotRegistry)
	require.NoError(t, native.CloseAll())

	args.RetainDRWAReplayHistory = true
	retained := open()
	defer func() { require.NoError(t, retained.CloseAll()) }()
	for _, item := range records {
		got, getErr := retained.Get(item.unit, item.key)
		require.NoError(t, getErr, "unit %s", item.unit)
		require.Equal(t, item.data, got)
		hash := sha256.Sum256(got)
		require.Equal(t, item.key, hash[:])
	}
	got, err := retained.Get(nonceUnit, nonceKey)
	require.NoError(t, err)
	require.Equal(t, anchorHash, got)
}

// A separately configured full-archive peer can keep its own old native
// epoch. This is a capability check, not a guarantee that one is reachable.
func TestQualX59FullArchiveNativeEpochSourceAfterReopen(t *testing.T) {
	args := createMockArgument(t)
	args.PrefsConfig.FullArchive = true
	args.RetainDRWAReplayHistory = false
	args.Config.StoragePruning.NumActivePersisters = 4
	args.Config.StoragePruning.NumEpochsToKeep = 4
	args.Config.StoragePruning.FullArchiveNumActivePersisters = 4
	args.Config.DbLookupExtensions.Enabled = false
	var handlers []epochStart.ActionHandler
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{RegisterHandlerCalled: func(handler epochStart.ActionHandler) {
		handlers = append(handlers, handler)
	}}
	open := func() dataRetriever.StorageService {
		factory, err := NewStorageServiceFactory(args)
		require.NoError(t, err)
		service, err := factory.CreateForShard()
		require.NoError(t, err)
		return service
	}
	service := open()
	units := []dataRetriever.UnitType{
		dataRetriever.MetaBlockUnit,
		dataRetriever.BlockHeaderUnit,
		dataRetriever.ProofsUnit,
		dataRetriever.MiniBlockUnit,
		dataRetriever.UnsignedTransactionUnit,
	}
	keys := make(map[dataRetriever.UnitType][]byte)
	values := make(map[dataRetriever.UnitType][]byte)
	for _, unit := range units {
		value := []byte(fmt.Sprintf("full archive native epoch-zero unit %d", unit))
		hash := sha256.Sum256(value)
		keys[unit] = hash[:]
		values[unit] = value
		storer, err := service.GetStorer(unit)
		require.NoError(t, err)
		require.NoError(t, storer.PutInEpoch(hash[:], value, 0))
	}
	nonceKey := []byte{0, 0, 0, 0, 0, 0, 0, 91}
	nonces, err := service.GetStorer(dataRetriever.MetaHdrNonceHashDataUnit)
	require.NoError(t, err)
	require.NoError(t, nonces.Put(nonceKey, keys[dataRetriever.MetaBlockUnit]))
	sort.SliceStable(handlers, func(i, j int) bool { return handlers[i].NotifyOrder() < handlers[j].NotifyOrder() })
	for epoch := uint32(1); epoch <= 5; epoch++ {
		for _, handler := range handlers {
			handler.EpochStartAction(&block.MetaBlock{Epoch: epoch, Nonce: uint64(epoch + 1)})
		}
		service.SetEpochForPutOperation(epoch)
	}
	require.NoError(t, service.CloseAll())
	require.DirExists(t, args.PathManager.PathForEpoch("0", 0, args.Config.MetaBlockStorage.DB.FilePath))
	args.CurrentEpoch = 5
	args.EpochStartNotifier = &storageMock.EpochStartNotifierStub{}
	reopened := open()
	defer func() { require.NoError(t, reopened.CloseAll()) }()
	for _, unit := range units {
		storer, err := reopened.GetStorer(unit)
		require.NoError(t, err)
		got, err := storer.GetFromEpoch(keys[unit], 0)
		require.NoError(t, err, "unit %s", unit)
		require.Equal(t, values[unit], got)
		hash := sha256.Sum256(got)
		require.Equal(t, keys[unit], hash[:])
	}
	got, err := reopened.Get(dataRetriever.MetaHdrNonceHashDataUnit, nonceKey)
	require.NoError(t, err)
	require.Equal(t, keys[dataRetriever.MetaBlockUnit], got)
}

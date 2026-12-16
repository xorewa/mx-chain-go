package bootstrap

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pathmanager"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50ShuffledMetaStorageReturnsSelectedEpoch(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	root := t.TempDir()
	paths, err := pathmanager.NewPathManager(
		filepath.Join(root, "Epoch_[E]", "Shard_[S]", "[I]"),
		filepath.Join(root, "Static", "Shard_[S]", "[I]"), root,
	)
	require.NoError(t, err)
	cc.PathHdl = paths
	args := createMockEpochStartBootstrapArgs(cc, crypto)
	args.DRWAConfigured = true
	args.GeneralConfig.GeneralSettings.StartInEpochEnabled = true
	args.DestinationShardAsObserver = common.DisabledShardIDAsObserver
	args.LatestStorageDataProvider = &mock.LatestStorageDataProviderStub{GetCalled: func() (storage.LatestDataFromStorage, error) {
		return storage.LatestDataFromStorage{Epoch: 1, ShardID: 0, LastRound: 11}, nil
	}}
	pubKey, err := crypto.PublicKey().ToByteArray()
	require.NoError(t, err)
	membership := &nodesCoordinator.EpochValidators{EligibleValidators: map[string][]*nodesCoordinator.SerializableValidator{
		strconv.FormatUint(uint64(core.MetachainShardId), 10): {{PubKey: pubKey, Chances: 1}},
	}}
	registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 1,
		EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"0": membership, "1": membership}}
	shard0 := &block.Header{Epoch: 0, ShardID: 0}
	shard1 := &block.Header{Epoch: 0, ShardID: 1}
	shard0Hash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), shard0)
	require.NoError(t, err)
	shard1Hash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), shard1)
	require.NoError(t, err)
	meta := &block.MetaBlock{Epoch: 1, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{
		{ShardID: 0, HeaderHash: shard0Hash}, {ShardID: 1, HeaderHash: shard1Hash},
	}}}
	metaHash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), meta)
	require.NoError(t, err)
	encode := func(v any) []byte { b, e := json.Marshal(v); require.NoError(t, e); return b }
	round := encode(&bootstrapStorage.RoundNum{Num: 11})
	bootstrap := encode(&bootstrapStorage.BootstrapData{LastHeader: bootstrapStorage.BootstrapHeaderInfo{Epoch: 0, ShardId: 0},
		NodesCoordinatorConfigKey: []byte("registry")})
	storer := &storageStubs.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
		switch string(key) {
		case common.HighestRoundFromBootStorage:
			return round, nil
		case "11":
			return bootstrap, nil
		default:
			return nil, storage.ErrKeyNotFound
		}
	}, SearchFirstCalled: func(key []byte) ([]byte, error) {
		switch string(key) {
		case common.NodesCoordinatorRegistryKeyPrefix + "registry":
			return encode(registry), nil
		case core.EpochStartIdentifier(1):
			return encode(meta), nil
		default:
			return nil, storage.ErrKeyNotFound
		}
	}}
	args.StorageUnitOpener = &storageStubs.UnitOpenerStub{GetMostRecentStorageUnitCalled: func(config.DBConfig) (storage.Storer, error) {
		return storer, nil
	}}
	e, err := NewEpochStartBootstrap(args)
	require.NoError(t, err)
	t.Cleanup(e.closeTrieComponents)
	e.initializeFromLocalStorage()
	require.True(t, e.baseData.storageExists)
	e.dataPool = buildRebuildTestDataPool()
	requested := make(map[string]int)
	e.dataPool.(*dataRetrieverMock.PoolsHolderStub).HeadersCalled = func() dataRetriever.HeadersPool {
		return &mock.HeadersCacherStub{GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
			for _, entry := range []struct {
				hash   []byte
				header data.HeaderHandler
			}{{metaHash, meta}, {shard0Hash, shard0}, {shard1Hash, shard1}} {
				if bytes.Equal(hash, entry.hash) {
					requested[string(hash)]++
					return entry.header, nil
				}
			}
			return nil, storage.ErrKeyNotFound
		}}
	}
	e.whiteListHandler = &testscommon.WhiteListHandlerStub{}
	e.whiteListerVerifiedTxs = &testscommon.WhiteListHandlerStub{}
	e.interceptedDataVerifierFactory = &processMock.InterceptedDataVerifierFactoryMock{}
	oldest := uint32(0)
	e.drwaOldestEpoch = &oldest
	params, err := e.prepareEpochFromStorage()
	require.NoError(t, err)
	require.Equal(t, uint32(1), params.Epoch)
	require.Equal(t, core.MetachainShardId, params.SelfShardId)
	require.Equal(t, registry.CurrentEpoch, params.NodesConfig.GetCurrentEpoch())
	require.Equal(t, uint32(2), params.NumOfShards)
	require.Equal(t, &oldest, params.DRWAOldestEpoch)
	require.True(t, e.shuffledOut)
	for _, hash := range [][]byte{metaHash, shard0Hash, shard1Hash} {
		require.Positive(t, requested[string(hash)])
	}
}

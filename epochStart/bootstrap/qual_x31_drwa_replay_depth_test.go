package bootstrap

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	headerMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	cryptoMocks "github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/update"
	"github.com/stretchr/testify/require"
)

func TestQualX31DRWASupernovaFullDepth(t *testing.T) {
	configuredGap := uint32(testscommon.GetGeneralConfig().GeneralSettings.EffectiveMaxProposalNonceGap())
	require.Positive(t, configuredGap)
	shipped, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	shippedGap := uint32(shipped.GeneralSettings.EffectiveMaxProposalNonceGap())
	for _, tc := range []struct {
		name                  string
		anchorLag, gap, jumps uint32
		expectedDepth         uint32
	}{
		{"depth_2_result_in_previous_epoch", 1, 1, 0, 2},
		{"depth_3", 1, 2, 1, 3},
		{"depth_4", 1, 3, 2, 4},
		{"anchor_two_epochs_behind", 2, 1, 0, 3},
		{"configured_nonce_gap_anchor_two_epochs_behind", 2, configuredGap, configuredGap - 1, 2 + configuredGap},
		{"shipped_nonce_gap_anchor_two_epochs_behind", 2, shippedGap, shippedGap - 1, 2 + shippedGap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := tc.expectedDepth + 6
			wantOldest := selected - tc.expectedDepth
			bootstrapper, key, anchor, hashes := x31FullDepthSource(t, selected, selected-tc.anchorLag, tc.gap, tc.jumps)
			original := bootstrapper.nodesConfig

			blocks, err := bootstrapper.completeDRWAReplayHistory(anchor, nil)
			require.NoError(t, err)
			require.NotNil(t, bootstrapper.drwaOldestEpoch)
			require.Equal(t, wantOldest, *bootstrapper.drwaOldestEpoch)
			require.Len(t, blocks, int(tc.expectedDepth+1))
			require.Len(t, *hashes, int(tc.expectedDepth-1))
			for i, epoch := range *hashes {
				require.Equal(t, selected-2-uint32(i), epoch)
			}
			for _, epoch := range []uint32{selected - 1, selected} {
				coordinate := strconv.FormatUint(uint64(epoch), 10)
				require.Equal(t, original.GetEpochsConfig()[coordinate], bootstrapper.nodesConfig.GetEpochsConfig()[coordinate])
			}

			// Reopen the on-disk registry through a fresh store and coordinator.
			// The saved shard coordinate can lag the selected metachain epoch.
			dbPath := filepath.Join(t.TempDir(), "BootstrapData")
			openBootUnit := func() *storageunit.Unit {
				persister, openErr := database.NewSerialDB(dbPath, 1, 20, 10, 10)
				require.NoError(t, openErr)
				registryCache, cacheErr := cache.NewLRUCache(16)
				require.NoError(t, cacheErr)
				unit, unitErr := storageunit.NewStorageUnit(registryCache, persister)
				require.NoError(t, unitErr)
				return unit
			}
			writer := openBootUnit()
			registry := bootstrapper.nodesConfig
			registry.SetCurrentEpoch(anchor.GetEpoch())
			encoded, err := bootstrapper.nodesCoordinatorRegistryFactory.GetRegistryData(registry, selected)
			require.NoError(t, err)
			const snapshot = "native-replay-range"
			require.NoError(t, writer.Put([]byte(common.NodesCoordinatorRegistryKeyPrefix+snapshot), encoded))
			require.NoError(t, writer.Close())
			bootUnit := openBootUnit()
			defer func() { require.NoError(t, bootUnit.Close()) }()
			coordinator := x11OpenCoordinator(t, bootstrapper, key, bootUnit)
			replay := coordinator.(interface {
				InstallDRWABootstrapReplaySets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32, uint32) error
				LoadDRWAStateForReplay([]byte, uint32) error
			})
			require.NoError(t, replay.InstallDRWABootstrapReplaySets(registry, selected, 1, 0, wantOldest))
			require.NoError(t, replay.LoadDRWAStateForReplay([]byte(snapshot), wantOldest))
			before := coordinator.NodesCoordinatorToRegistry(selected)
			for epoch := wantOldest; epoch <= selected; epoch++ {
				sets, setErr := coordinator.GetAllEligibleValidatorsPublicKeys(epoch)
				require.NoError(t, setErr)
				require.NotEmpty(t, sets[0])
				require.NotEmpty(t, sets[core.MetachainShardId])
				require.NotNil(t, before.GetEpochsConfig()[strconv.FormatUint(uint64(epoch), 10)])
			}

			// Delete only the oldest set. Startup and late reload must both
			// refuse, leaving the ready coordinator and selected key intact.
			legacy := registry.(*nodesCoordinator.NodesCoordinatorRegistry)
			delete(legacy.EpochsConfig, strconv.FormatUint(uint64(wantOldest), 10))
			missing, err := bootstrapper.nodesCoordinatorRegistryFactory.GetRegistryData(legacy, selected)
			require.NoError(t, err)
			const incomplete = "incomplete-replay-range"
			require.NoError(t, bootUnit.Put([]byte(common.NodesCoordinatorRegistryKeyPrefix+incomplete), missing))
			const refusal = "DRWA epoch validator readiness failed: epoch nodes configuration does not exist epoch=%d"
			err = replay.InstallDRWABootstrapReplaySets(legacy, selected, 1, 0, wantOldest)
			require.EqualError(t, err, fmt.Sprintf(refusal, wantOldest))
			err = replay.LoadDRWAStateForReplay([]byte(incomplete), wantOldest)
			require.EqualError(t, err, fmt.Sprintf(refusal, wantOldest))
			require.Equal(t, before, coordinator.NodesCoordinatorToRegistry(selected))
			require.Equal(t, []byte(snapshot), coordinator.GetSavedStateKey())
			t.Logf("selected=%d anchor=%d nonce gap=%d oldest=%d fetched=%v", selected, anchor.GetEpoch(), tc.gap, wantOldest, *hashes)
		})
	}
}

func x31FullDepthSource(t *testing.T, selected, anchorEpoch, gap, jumps uint32) (*epochStartBootstrap, []byte, *block.HeaderV3, *[]uint32) {
	t.Helper()
	cc, crypto := createComponentsForEpochStart()
	cc.IntMarsh = &marshal.GogoProtoMarshalizer{}
	cc.UInt64ByteSliceConv = uint64ByteSlice.NewBigEndianConverter()
	keys := createPkBytes(1)
	chainParams := cc.ChainParametersHandler().(*chainParameters.ChainParametersHandlerStub)
	chainParams.ChainParametersForEpochCalled = func(uint32) (config.ChainParametersByEpochConfig, error) {
		params := chainParams.CurrentChainParameters()
		params.ShardMinNumNodes, params.MetachainMinNumNodes = 1, 1
		return params, nil
	}
	args := createMockEpochStartBootstrapArgs(cc, crypto)
	args.DRWAConfigured = true
	args.GenesisNodesConfig = getNodesConfigMock(1)
	var err error
	args.GenesisShardCoordinator, err = sharding.NewMultiShardCoordinator(1, 0)
	require.NoError(t, err)
	args.NodesCoordinatorRegistryFactory, err = nodesCoordinator.NewNodesCoordinatorRegistryFactory(cc.IntMarsh, 99999)
	require.NoError(t, err)
	args.NodeShuffler, err = nodesCoordinator.NewHashValidatorsShuffler(&nodesCoordinator.NodesShufflerArgs{EnableEpochsHandler: cc.EnableEpochsHandler()})
	require.NoError(t, err)
	args.Rater.(*mock.RaterStub).GetChanceCalled = func(rating uint32) uint32 { return rating + 1 }
	crypto.PubKey = &cryptoMocks.PublicKeyStub{ToByteArrayStub: func() ([]byte, error) { return keys[0], nil }}
	bootstrapper, err := NewEpochStartBootstrap(args)
	require.NoError(t, err)
	bootstrapper.shardCoordinator = args.GenesisShardCoordinator
	bootstrapper.dataPool = dataRetrieverMock.NewPoolsHolderMock()
	bootstrapper.requestHandler = &testscommon.RequestHandlerStub{}
	bootstrapper.syncedHeaders = make(map[string]data.HeaderHandler)

	hash := func(value interface{}) []byte {
		digest, hashErr := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), value)
		require.NoError(t, hashErr)
		return digest
	}
	executed := &block.HeaderV3{Nonce: 100, Epoch: anchorEpoch - jumps - 1}
	execution := &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
		HeaderNonce: executed.GetNonce(), HeaderEpoch: executed.GetEpoch(), HeaderHash: hash(executed),
	}}
	anchor := executed
	for i := uint32(0); i < gap; i++ {
		parent := hash(anchor)
		bootstrapper.syncedHeaders[string(parent)] = anchor
		anchor = &block.HeaderV3{
			Epoch: anchorEpoch - jumps + min(jumps, i), Nonce: anchor.GetNonce() + 1,
			PrevHash: parent, LastExecutionResult: execution,
		}
	}

	metas := make(map[string]data.MetaHeaderHandler)
	var prevHash []byte
	for epoch := uint32(1); epoch <= selected; epoch++ {
		peer := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId}
		for _, shard := range []uint32{0, core.MetachainShardId} {
			raw, marshalErr := cc.IntMarsh.Marshal(&state.ShardValidatorInfo{
				PublicKey: keys[shard], ShardId: shard, List: string(common.EligibleList), TempRating: initRating + epoch,
			})
			require.NoError(t, marshalErr)
			peer.TxHashes = append(peer.TxHashes, raw)
		}
		peerHash := hash(peer)
		bootstrapper.dataPool.MiniBlocks().Put(peerHash, peer, peer.Size())
		meta := &block.MetaBlockV3{
			Epoch: epoch, Nonce: uint64(epoch) * 10, PrevRandSeed: []byte{byte(epoch)},
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult: &block.BaseExecutionResult{HeaderNonce: uint64(epoch)*10 - 1},
			}},
			EpochStart: block.EpochStart{
				LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0, HeaderHash: hash(anchor)}},
				Economics:            block.Economics{PrevEpochStartHash: prevHash},
			},
			ExecutionResults: []*block.MetaExecutionResult{{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: peerHash, Type: block.PeerBlock}}}},
		}
		prevHash = hash(meta)
		metas[string(prevHash)] = meta
		if epoch == selected-1 {
			bootstrapper.prevEpochStartMeta = meta
		} else if epoch == selected {
			bootstrapper.epochStartMeta = meta
		}
	}
	bootstrapper.baseData.numberOfShards = 1
	bootstrapper.destinationShardAsObserver = 0
	_, err = bootstrapper.processNodesConfig(keys[0])
	require.NoError(t, err)

	var fetched []uint32
	var reply map[string]data.HeaderHandler
	bootstrapper.headersSyncer = &headerMocks.HeadersByHashSyncerStub{
		SyncMissingHeadersByHashCalled: func(shards []uint32, requested [][]byte, _ context.Context) error {
			require.Equal(t, []uint32{core.MetachainShardId}, shards)
			require.Len(t, requested, 1)
			header := metas[string(requested[0])]
			require.NotNil(t, header)
			fetched = append(fetched, header.GetEpoch())
			reply = map[string]data.HeaderHandler{string(requested[0]): header}
			return nil
		},
		GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return reply, nil },
	}
	return bootstrapper, keys[0], anchor, &fetched
}

func TestQualX31DRWAReplayRangeRefusesInvalidAnchors(t *testing.T) {
	bootstrapper, _, anchor, fetched := x31FullDepthSource(t, 9, 8, 2, 1)
	original := bootstrapper.nodesConfig

	future := *anchor
	future.Epoch = 10
	_, err := bootstrapper.completeDRWAReplayHistory(&future, nil)
	require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)

	delete(bootstrapper.syncedHeaders, string(anchor.GetPrevHash()))
	bootstrapper.headersSyncer = &headerMocks.HeadersByHashSyncerStub{
		SyncMissingHeadersByHashCalled: func([]uint32, [][]byte, context.Context) error {
			return update.ErrTimeIsOut
		},
	}
	_, err = bootstrapper.completeDRWAReplayHistory(anchor, nil)
	require.ErrorIs(t, err, update.ErrTimeIsOut)

	bootstrapper.headersSyncer = &headerMocks.HeadersByHashSyncerStub{}
	_, err = bootstrapper.completeDRWAReplayHistory(anchor, nil)
	require.ErrorIs(t, err, epochStart.ErrMissingHeader)
	require.Empty(t, *fetched)
	require.Nil(t, bootstrapper.drwaOldestEpoch)
	require.Same(t, original, bootstrapper.nodesConfig)
}

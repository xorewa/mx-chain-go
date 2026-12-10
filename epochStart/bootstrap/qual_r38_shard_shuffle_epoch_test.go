package bootstrap

import (
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Feed the actual upstream SaveDataToStorage output into new native
// coordinators. The headers and validator sets are local labelled fixtures;
// this is neither a deployed network nor new proof/authority material.
func TestQualR38NativeBootstrapRegistryCoordinates(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		shard, selected, headerEpoch uint32
		loadErr                      error
	}{
		{"shard_previous", 0, 1, 0, nil},
		{"shard_current", 0, 1, 1, nil},
		{"meta_current", core.MetachainShardId, 1, 1, nil},
		{"shard_previous_epoch_three", 0, 3, 2, nodesCoordinator.ErrDRWAEpochReadiness},
		{"shard_current_epoch_three", 0, 3, 3, nil},
		{"meta_current_epoch_three", core.MetachainShardId, 3, 3, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := tc.selected
			m := &marshal.GogoProtoMarshalizer{}
			registryFactory, err := nodesCoordinator.NewNodesCoordinatorRegistryFactory(m, 444)
			require.NoError(t, err)
			args := getSyncValidatorStatusArgs()
			args.Marshalizer = m
			args.NodesCoordinatorRegistryFactory = registryFactory
			args.ChainParametersHandler = &chainParameters.ChainParametersHandlerStub{
				ChainParametersForEpochCalled: func(uint32) (config.ChainParametersByEpochConfig, error) {
					return config.ChainParametersByEpochConfig{ShardConsensusGroupSize: 1, MetachainConsensusGroupSize: 1}, nil
				},
			}
			first, err := NewSyncValidatorStatus(args)
			require.NoError(t, err)
			genesis := first.nodeCoordinator.NodesCoordinatorToRegistry(0).GetEpochsConfig()["0"]
			require.NotNil(t, genesis)
			initial := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: selected,
				EpochsConfig: map[string]*nodesCoordinator.EpochValidators{}}
			// The existing native genesis fixture is used for both epoch
			// memberships. Its selected coordinate is written by the real handler.
			for _, epoch := range []uint32{0, selected - 1, selected} {
				initial.EpochsConfig[strconv.FormatUint(uint64(epoch), 10)] = &nodesCoordinator.EpochValidators{
					EligibleValidators: genesis.GetEligibleValidators(), WaitingValidators: genesis.GetWaitingValidators(),
					LeavingValidators: genesis.GetLeavingValidators(),
				}
			}
			// A fresh native coordinator has its own boot store. Use that
			// store for only the BootstrapUnit of the actual save handler so
			// the subsequent native LoadState sees precisely the written bytes.
			fresh, err := NewSyncValidatorStatus(args)
			require.NoError(t, err)
			memory := genericMocks.NewChainStorerMock(selected)
			storageArgs := createStorageHandlerArgs()
			shardCoordinator := &mock.ShardCoordinatorStub{
				SelfIdCalled: func() uint32 { return tc.shard },
			}
			base := &baseStorageHandler{
				storageService: &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					if unit == dataRetriever.BootstrapUnit {
						return fresh.memDB, nil
					}
					return memory.GetStorer(unit)
				}},
				shardCoordinator: shardCoordinator,
				marshalizer:      m, hasher: storageArgs.Hasher, currentEpoch: selected,
				uint64Converter: storageArgs.Uint64Converter, nodesCoordinatorRegistryFactory: registryFactory,
				proofsPool: storageArgs.ProofsPool, enableEpochsHandler: storageArgs.EnableEpochsHandler,
			}
			seed, metaHash := []byte("registry seed"), []byte("meta header")
			meta := &block.MetaBlock{Epoch: selected, Nonce: 2, PrevRandSeed: seed}
			prev := &block.MetaBlock{Epoch: selected - 1, Nonce: 1}
			components := &ComponentsNeededForBootstrap{
				EpochStartMetaBlock: meta, PreviousEpochStart: prev, NodesConfig: initial,
				Headers:          map[string]data.HeaderHandler{string(metaHash): prev},
				ShardCoordinator: shardCoordinator,
			}
			if tc.shard == core.MetachainShardId {
				require.NoError(t, (&metaStorageHandler{baseStorageHandler: base}).SaveDataToStorage(components))
			} else {
				meta.EpochStart.LastFinalizedHeaders = []block.EpochStartShardData{
					{ShardID: tc.shard, Nonce: 1, FirstPendingMetaBlock: metaHash, LastFinishedMetaBlock: metaHash},
				}
				components.ShardHeader = &block.Header{Epoch: tc.headerEpoch, Nonce: 1, ShardID: tc.shard}
				require.NoError(t, (&shardStorageHandler{baseStorageHandler: base}).SaveDataToStorage(components, components.ShardHeader, false, nil))
			}
			key := append([]byte(common.NodesCoordinatorRegistryKeyPrefix), seed...)
			b, err := fresh.memDB.Get(key)
			require.NoError(t, err)
			decoded, err := registryFactory.CreateNodesCoordinatorRegistry(b)
			require.NoError(t, err)
			require.Equal(t, tc.headerEpoch, decoded.GetCurrentEpoch())
			installer, ok := fresh.nodeCoordinator.(interface {
				InstallDRWABootstrapSets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error
				GetAllEligibleValidatorsPublicKeysForShard(uint32, uint32) ([]string, error)
				LoadState([]byte) error
			})
			require.True(t, ok)
			require.NoError(t, installer.InstallDRWABootstrapSets(decoded, selected, 1, tc.shard))
			for _, epoch := range []uint32{selected - 1, selected} {
				for _, shard := range []uint32{0, core.MetachainShardId} {
					keys, readErr := installer.GetAllEligibleValidatorsPublicKeysForShard(epoch, shard)
					require.NoError(t, readErr)
					var want []string
					for _, validator := range genesis.GetEligibleValidators()[strconv.FormatUint(uint64(shard), 10)] {
						want = append(want, string(validator.PubKey))
					}
					require.NotEmpty(t, want)
					require.ElementsMatch(t, want, keys)
				}
			}
			if tc.loadErr != nil {
				// At E >= 3 the rebuilt E/E-1 sets need not include E-2.
				// Keep the existing native-load guard: whether the first
				// executable shard block can require E-2 needs resolution.
				before := fresh.nodeCoordinator.NodesCoordinatorToRegistry(selected)
				loadErr := installer.LoadState(seed)
				require.ErrorIs(t, loadErr, tc.loadErr)
				require.ErrorIs(t, loadErr, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
				require.Equal(t, before, fresh.nodeCoordinator.NodesCoordinatorToRegistry(selected))
				return
			}
			require.NoError(t, installer.LoadState(seed))
			require.Equal(t, tc.headerEpoch, fresh.nodeCoordinator.NodesCoordinatorToRegistry(selected).GetCurrentEpoch())
		})
	}
}

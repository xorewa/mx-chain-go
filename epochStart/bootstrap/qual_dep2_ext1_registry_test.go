package bootstrap

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// The local storage selector is read-only: it must refuse incomplete retained
// registry evidence before publishing parameters, without modifying storage.
// The records below are synthetic test suppliers, not admitted node state.
func TestQualDep2EXT1RetainedRegistryEpochs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		epoch uint32
	}{
		{"selected", 4},
		{"anchor", 3},
		{"first-required-predecessor", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, omit := range []bool{false, true} {
				name := "complete-control"
				if omit {
					name = "missing-required-epoch"
				}
				t.Run(name, func(t *testing.T) {
					cc, crypto := createComponentsForEpochStart()
					args := createMockEpochStartBootstrapArgs(cc, crypto)
					args.DRWAConfigured = true
					args.GeneralConfig.GeneralSettings.StartInEpochEnabled = true
					args.GeneralConfig.EpochStartConfig.GenesisEpoch = 2
					args.DestinationShardAsObserver = 0
					args.LatestStorageDataProvider = &mock.LatestStorageDataProviderStub{
						GetCalled: func() (storage.LatestDataFromStorage, error) {
							return storage.LatestDataFromStorage{Epoch: 4, ShardID: 0, LastRound: 33}, nil
						},
					}
					encode := func(v interface{}) []byte {
						t.Helper()
						b, err := json.Marshal(v)
						require.NoError(t, err)
						return b
					}
					registry := &nodesCoordinator.NodesCoordinatorRegistry{
						CurrentEpoch: 4,
						EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": {}, "3": {}, "4": {}},
					}
					if omit {
						delete(registry.EpochsConfig, fmt.Sprint(tc.epoch))
					}
					root := []byte("synthetic retained root")
					records := map[string][]byte{
						common.HighestRoundFromBootStorage: encode(&bootstrapStorage.RoundNum{Num: 33}),
						"33": encode(&bootstrapStorage.BootstrapData{
							LastHeader:                bootstrapStorage.BootstrapHeaderInfo{Epoch: 3, ShardId: 0},
							NodesCoordinatorConfigKey: []byte("registry"),
						}),
						common.NodesCoordinatorRegistryKeyPrefix + "registry": encode(registry),
						core.EpochStartIdentifier(4): encode(&block.MetaBlock{
							Epoch: 4, RootHash: root, EpochStart: block.EpochStart{
								LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}, {ShardID: 1}},
							},
						}),
					}
					before := encode(records)
					read := func(key []byte) ([]byte, error) {
						b, ok := records[string(key)]
						if !ok {
							return nil, storage.ErrKeyNotFound
						}
						return b, nil
					}
					writes := 0
					write := func() error { writes++; return nil }
					storer := &storageStubs.StorerStub{
						GetCalled: read, SearchFirstCalled: read,
						PutCalled:                    func(_, _ []byte) error { return write() },
						PutInEpochCalled:             func(_, _ []byte, _ uint32) error { return write() },
						RemoveCalled:                 func(_ []byte) error { return write() },
						RemoveFromCurrentEpochCalled: func(_ []byte) error { return write() },
						DestroyUnitCalled:            write,
					}
					args.StorageUnitOpener = &storageStubs.UnitOpenerStub{
						GetMostRecentStorageUnitCalled: func(config.DBConfig) (storage.Storer, error) { return storer, nil },
					}
					e, err := NewEpochStartBootstrap(args)
					require.NoError(t, err)
					e.initializeFromLocalStorage()
					require.True(t, e.baseData.storageExists)
					previousStorage, previousTrie := e.storageService, e.trieContainer
					params, err := e.prepareEpochFromStorage()
					if omit {
						require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
						require.EqualError(t, err, fmt.Sprintf("%s: epoch %d", epochStart.ErrMissingNodesConfigForBootstrapEpoch, tc.epoch))
						require.Equal(t, Parameters{}, params)
					} else {
						require.NoError(t, err)
						oldest := uint32(2)
						require.Equal(t, Parameters{Epoch: 4, SelfShardId: 0, NumOfShards: 2, NodesConfig: registry, DRWAOldestEpoch: &oldest}, params)
					}
					require.EqualValues(t, 4, e.baseData.lastEpoch)
					require.EqualValues(t, 3, e.drwaPersistedAnchor)
					require.EqualValues(t, 2, e.startEpoch)
					require.Zero(t, e.baseData.shardId)
					require.False(t, e.shuffledOut)
					require.Equal(t, registry, e.nodesConfig)
					require.Equal(t, root, e.epochStartMeta.GetRootHash())
					require.Equal(t, before, encode(records))
					require.Zero(t, writes)
					// No account journal exists at this pre-trie stage.
					require.True(t, previousStorage == e.storageService)
					require.True(t, previousTrie == e.trieContainer)
				})
			}
		})
	}
}

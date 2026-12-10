package bootstrap

import (
	"encoding/json"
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
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// An interrupted native storage refresh can leave the latest epoch-start
// header unavailable while the previous header and newer registry remain.
// The ordinary storage fallback is left alone; DRWA must check the selected
// coordinate before replacing the old shard's trie components.
func TestQualR38DRWAShuffledStorageReadinessCoordinates(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		latest     bool
		older      bool
		want       error
	}{
		{"DRWA storage fallback", true, false, false, epochStart.ErrMissingNodesConfigForBootstrapEpoch},
		{"DRWA storage fallback with retained history", true, false, true, epochStart.ErrMissingNodesConfigForBootstrapEpoch},
		{"ordinary storage fallback", false, false, false, trie.ErrNilPathManager},
		{"ordinary storage fallback with retained history", false, false, true, trie.ErrNilPathManager},
		{"DRWA current coordinate", true, true, false, trie.ErrNilPathManager},
		{"DRWA current coordinate with retained history", true, true, true, trie.ErrNilPathManager},
		{"ordinary current coordinate", false, true, false, trie.ErrNilPathManager},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, crypto := createComponentsForEpochStart()
			args := createMockEpochStartBootstrapArgs(cc, crypto)
			args.DRWAConfigured = tc.configured
			args.GeneralConfig.GeneralSettings.StartInEpochEnabled = true
			args.DestinationShardAsObserver = common.DisabledShardIDAsObserver
			args.LatestStorageDataProvider = &mock.LatestStorageDataProviderStub{
				GetCalled: func() (storage.LatestDataFromStorage, error) {
					return storage.LatestDataFromStorage{Epoch: 3, ShardID: 0, LastRound: 33}, nil
				},
			}
			pubKey, err := crypto.PublicKey().ToByteArray()
			require.NoError(t, err)
			// Model the native reader's persisted membership at the two
			// available epochs, with the node assigned to shard 1.
			member := func() *nodesCoordinator.EpochValidators {
				return &nodesCoordinator.EpochValidators{EligibleValidators: map[string][]*nodesCoordinator.SerializableValidator{
					"1": {{PubKey: pubKey, Chances: 1}},
				}}
			}
			registry := &nodesCoordinator.NodesCoordinatorRegistry{
				CurrentEpoch: 3,
				EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": member(), "3": member()},
			}
			if tc.older {
				registry.EpochsConfig["1"] = member()
			}
			encode := func(v interface{}) []byte {
				t.Helper()
				raw, e := json.Marshal(v)
				require.NoError(t, e)
				return raw
			}
			rawRegistry := encode(registry)
			round := encode(&bootstrapStorage.RoundNum{Num: 33})
			bootstrap := encode(&bootstrapStorage.BootstrapData{
				LastHeader: bootstrapStorage.BootstrapHeaderInfo{Epoch: 2, ShardId: 0}, NodesCoordinatorConfigKey: []byte("registry"),
			})
			meta := func(epoch uint32) []byte {
				return encode(&block.MetaBlock{Epoch: epoch, EpochStart: block.EpochStart{
					LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}, {ShardID: 1}},
				}})
			}
			writes := 0
			storer := &storageStubs.StorerStub{
				GetCalled: func(key []byte) ([]byte, error) {
					switch string(key) {
					case common.HighestRoundFromBootStorage:
						return round, nil
					case "33":
						return bootstrap, nil
					default:
						return nil, storage.ErrKeyNotFound
					}
				},
				SearchFirstCalled: func(key []byte) ([]byte, error) {
					switch string(key) {
					case common.NodesCoordinatorRegistryKeyPrefix + "registry":
						return rawRegistry, nil
					case core.EpochStartIdentifier(3):
						if tc.latest {
							return meta(3), nil
						}
						return nil, storage.ErrKeyNotFound
					case core.EpochStartIdentifier(2):
						return meta(2), nil
					default:
						return nil, storage.ErrKeyNotFound
					}
				},
				PutCalled: func(_, _ []byte) error {
					writes++
					return nil
				},
			}
			args.StorageUnitOpener = &storageStubs.UnitOpenerStub{
				GetMostRecentStorageUnitCalled: func(config.DBConfig) (storage.Storer, error) { return storer, nil },
			}
			e, err := NewEpochStartBootstrap(args)
			require.NoError(t, err)
			e.initializeFromLocalStorage()
			require.True(t, e.baseData.storageExists)
			// Stop the ordinary next step at the actual native trie factory
			// error. No new storage is created and no network is accessed.
			cc.PathHdl = nil
			previousStorage := e.storageService
			params, err := e.prepareEpochFromStorage()
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, Parameters{}, params)
			require.Equal(t, rawRegistry, encode(e.nodesConfig))
			require.Zero(t, writes)
			require.Zero(t, e.baseData.shardId)
			if tc.configured && !tc.latest {
				require.True(t, previousStorage == e.storageService, "old storage service was not replaced")
			}
		})
	}
}

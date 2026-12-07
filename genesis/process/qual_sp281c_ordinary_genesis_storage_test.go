package process

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/update"
	updateMock "github.com/multiversx/mx-chain-go/update/mock"
	"github.com/stretchr/testify/require"
)

func ordinaryCoverageStorageConfig() config.StorageConfig {
	return config.StorageConfig{
		Cache: config.CacheConfig{Type: "LRU", Capacity: 16, Shards: 1},
		DB:    config.DBConfig{Type: "MemoryDB", BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 10},
	}
}

func TestQualSP281COrdinaryGenesisMemoryStorage(t *testing.T) {
	conf := ordinaryCoverageStorageConfig()
	store, err := createStorer(conf, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.DestroyUnit()) })
	require.NoError(t, store.Put([]byte("fixture"), []byte("value")))
	value, err := store.Get([]byte("fixture"))
	require.NoError(t, err)
	require.Equal(t, []byte("value"), value)

	for _, change := range []func(*config.StorageConfig){
		func(c *config.StorageConfig) { c.DB.MaxBatchSize = int(c.Cache.Capacity) + 1 },
		func(c *config.StorageConfig) { c.Cache.Type = "unknown-test-cache" },
	} {
		invalid := conf
		change(&invalid)
		storer, err := createStorer(invalid, t.TempDir())
		require.Error(t, err)
		require.Nil(t, storer)
	}
}

func TestQualSP281COrdinaryGenesisImportConstructionRefusals(t *testing.T) {
	conf := ordinaryCoverageStorageConfig()
	for _, tc := range []struct {
		name, message string
		keys, values  config.StorageConfig
	}{
		{"keys", "while creating keys storer", config.StorageConfig{}, conf},
		{"values", "while creating keys-values storer", conf, config.StorageConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gbc := &genesisBlockCreator{arg: ArgsGenesisBlockCreator{WorkingDir: t.TempDir(),
				HardForkConfig: config.HardforkConfig{ImportKeysStorageConfig: tc.keys, ImportStateStorageConfig: tc.values}}}
			require.ErrorContains(t, gbc.createHardForkImportHandler(), tc.message)
			require.Nil(t, gbc.arg.importHandler)
		})
	}

	gbc := &genesisBlockCreator{arg: ArgsGenesisBlockCreator{
		WorkingDir: t.TempDir(), Core: &mock.CoreComponentsMock{IntMarsh: &mock.MarshalizerMock{}, Hash: &hashingMocks.HasherMock{}},
		ShardCoordinator: &mock.ShardCoordinatorMock{},
		HardForkConfig:   config.HardforkConfig{ImportKeysStorageConfig: conf, ImportStateStorageConfig: conf},
	}}
	require.ErrorIs(t, gbc.createHardForkImportHandler(), update.ErrNilTrieStorageManagers)
	require.Nil(t, gbc.arg.importHandler)
}

func TestQualSP281COrdinaryGenesisPropagatesImportFailure(t *testing.T) {
	failure := errors.New("fixture import unavailable")
	calls := 0
	gbc := &genesisBlockCreator{arg: ArgsGenesisBlockCreator{
		StartEpochNum:  7,
		HardForkConfig: config.HardforkConfig{AfterHardFork: true, StartEpoch: 7},
		importHandler:  &updateMock.ImportHandlerStub{ImportAllCalled: func() error { calls++; return failure }},
	}}
	headers, err := gbc.CreateGenesisBlocks()
	require.ErrorIs(t, err, failure)
	require.Nil(t, headers)
	require.Equal(t, 1, calls)
	require.Empty(t, gbc.GetIndexingData())
}

func TestQualSP281COrdinaryGenesisRejectsMissingRoundConfiguration(t *testing.T) {
	_, err := createProcessorsForShardGenesisBlock(ArgsGenesisBlockCreator{}, config.EnableEpochs{}, config.RoundConfig{})
	require.ErrorContains(t, err, string(common.DisableAsyncCallV1Flag))
	_, err = createProcessorsForMetaGenesisBlock(ArgsGenesisBlockCreator{}, config.EnableEpochs{}, config.RoundConfig{})
	require.ErrorContains(t, err, string(common.DisableAsyncCallV1Flag))
}

func TestQualSP281COrdinaryGenesisHeaderProducerRefusal(t *testing.T) {
	arg := ArgsGenesisBlockCreator{Core: &mock.CoreComponentsMock{Chain: "fixture"}, GenesisTime: 123,
		HardForkConfig: config.HardforkConfig{StartRound: 4, StartNonce: 5, StartEpoch: 6}}
	body := &block.Body{}
	failure := errors.New("fixture header unavailable")
	calls := 0
	producer := &updateMock.HardForkBlockProcessor{CreateBlockCalled: func(got *block.Body, chain string, round, nonce uint64, epoch uint32) (data.HeaderHandler, error) {
		calls++
		require.Same(t, body, got)
		require.Equal(t, "fixture", chain)
		require.Equal(t, uint64(4), round)
		require.Equal(t, uint64(5), nonce)
		require.Equal(t, uint32(6), epoch)
		return nil, failure
	}}
	for _, p := range []update.HardForkBlockProcessor{nil, producer} {
		want := failure
		if p == nil {
			want = update.ErrNilHardForkBlockProcessor
		}
		h, addresses, indexing, err := createShardGenesisBlockAfterHardFork(arg, body, p)
		require.ErrorIs(t, err, want)
		require.Nil(t, h)
		require.Nil(t, addresses)
		require.Nil(t, indexing)
		m, addresses, indexing, err := createMetaGenesisBlockAfterHardFork(arg, body, p)
		require.ErrorIs(t, err, want)
		require.Nil(t, m)
		require.Nil(t, addresses)
		require.Nil(t, indexing)
	}
	require.Equal(t, 2, calls)
}

func TestQualSP281COrdinaryGenesisMetaStorage(t *testing.T) {
	// Only isolated in-memory storers; no import or chain activation.
	for _, failAt := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.BootstrapUnit} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			failure := errors.New("fixture storage unavailable")
			calls := 0
			chain := &storageMock.ChainStorerStub{
				GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					calls++
					if unit == failAt {
						return nil, failure
					}
					return &storageMock.StorerStub{}, nil
				},
			}
			require.ErrorIs(t, saveGenesisMetaToStorage(chain, &mock.MarshalizerMock{}, &block.MetaBlock{Epoch: 5}), failure)
			if failAt == dataRetriever.MetaBlockUnit {
				require.Equal(t, 1, calls)
			} else {
				require.Equal(t, 2, calls)
			}
		})
	}
	hdr := &block.MetaBlock{Epoch: 5, Nonce: 13, Round: 17}
	marsh := &mock.MarshalizerMock{}
	chain := &storageMock.ChainStorerStub{}
	writes := make(map[dataRetriever.UnitType][]byte)
	chain.GetStorerCalled = func(unit dataRetriever.UnitType) (storage.Storer, error) {
		return &storageMock.StorerStub{PutCalled: func(key, value []byte) error {
			require.Equal(t, []byte(core.EpochStartIdentifier(5)), key)
			writes[unit] = append([]byte(nil), value...)
			return nil
		}}, nil
	}
	require.NoError(t, saveGenesisMetaToStorage(chain, marsh, hdr))
	require.Len(t, writes, 2)
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.BootstrapUnit} {
		var decoded block.MetaBlock
		require.NoError(t, marsh.Unmarshal(&decoded, writes[unit]))
		require.Equal(t, hdr.GetEpoch(), decoded.GetEpoch())
		require.Equal(t, hdr.GetNonce(), decoded.GetNonce())
		require.Equal(t, hdr.GetRound(), decoded.GetRound())
	}
}

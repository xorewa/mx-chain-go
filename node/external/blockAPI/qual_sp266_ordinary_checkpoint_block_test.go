package blockAPI

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	stats "github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	historyFactory "github.com/multiversx/mx-chain-go/dblookupext/factory"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary header/display specimen. Uses the stored header and native
// round and epoch index owners; the header, checkpoint, pool and unrelated
// collaborators are fixture suppliers, not evidence of network finality.
func TestQualSP266OrdinaryCheckpointBlockReadback(t *testing.T) {
	const epoch = uint32(9)
	const round, nonce = uint64(100), uint64(25)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	converter := uint64ByteSlice.NewBigEndianConverter()
	for _, shard := range []uint32{1, core.MetachainShardId} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			var header data.HeaderHandler = &block.Header{ShardID: shard, Epoch: epoch, Round: round, Nonce: nonce,
				TimeStamp: 1234, AccumulatedFees: big.NewInt(17), DeveloperFees: big.NewInt(2)}
			headerUnit, nonceUnit := dataRetriever.BlockHeaderUnit, dataRetriever.GetHdrNonceHashDataUnit(shard)
			if shard == core.MetachainShardId {
				header = &block.MetaBlock{Epoch: epoch, Round: round, Nonce: nonce,
					TimeStamp: 1234, AccumulatedFees: big.NewInt(17), DeveloperFees: big.NewInt(2),
					AccumulatedFeesInEpoch: big.NewInt(19), DevFeesInEpoch: big.NewInt(3)}
				headerUnit, nonceUnit = dataRetriever.MetaBlockUnit, dataRetriever.MetaHdrNonceHashDataUnit
			}
			raw, err := mar.Marshal(header)
			require.NoError(t, err)
			hash := hasher.Compute(string(raw))
			coordinates := []config.HardforkRecoveryHeaderConfig{}
			for _, id := range []uint32{0, 1, core.MetachainShardId} {
				h := hasher.Compute(fmt.Sprintf("TEST ONLY other header %d", id))
				if id == shard {
					h = hash
				}
				coordinates = append(coordinates, config.HardforkRecoveryHeaderConfig{ShardID: id, Hash: hex.EncodeToString(h)})
			}
			cfg := &config.Config{
				HardforkRoundExclusions: []config.HardforkRoundExclusionConfig{{StartRound: 101, EndRound: 110}},
				HardforkRecoveryCheckpoint: config.HardforkRecoveryCheckpointConfig{
					Enabled: true, Round: round, Headers: coordinates,
				},
			}
			configured, err := common.NewConfiguredRoundExclusionHandler(cfg)
			require.NoError(t, err)
			require.True(t, configured.HasExcludedRounds())
			require.False(t, common.IsHeaderExcluded(configured, round, shard, hash))

			root := t.TempDir()
			store := dataRetriever.NewChainStorer()
			t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
			for _, unit := range []dataRetriever.UnitType{
				dataRetriever.ESDTSuppliesUnit, dataRetriever.TxLogsUnit, dataRetriever.MiniBlockUnit,
				dataRetriever.RoundHdrHashDataUnit, dataRetriever.MiniblocksMetadataUnit, dataRetriever.EpochByHashUnit,
				dataRetriever.MiniblockHashByTxHashUnit, dataRetriever.ResultsHashesByTxHashUnit, nonceUnit,
			} {
				c, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 32, Shards: 1})
				require.NoError(t, err)
				db, err := database.NewLevelDB(filepath.Join(root, unit.String()), 1, 1, 10, 0)
				require.NoError(t, err)
				s, err := storageunit.NewStorageUnit(c, db)
				require.NoError(t, err)
				store.AddStorer(unit, s)
			}
			epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
			headStore, err := pruning.NewPruningStorer(pruning.StorerArgs{
				PruningEnabled: true, Identifier: headerUnit.String(),
				ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 2),
				PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, ep uint32, unit string) string {
					return filepath.Join(root, unit, fmt.Sprint(ep))
				}},
				CacheConf: storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
				PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
					return database.NewLevelDB(path, 1, 1, 10, 0)
				}},
				Notifier: &storageMock.EpochStartNotifierStub{}, EpochsData: epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
				OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return true }},
				CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return true }},
				MaxBatchSize:           1, StateStatsHandler: stats.NewStateStatistics(),
			})
			require.NoError(t, err)
			store.AddStorer(headerUnit, headStore)
			require.NoError(t, headStore.PutInEpoch(hash, raw, epoch))
			require.NoError(t, store.Put(nonceUnit, converter.ToByteSlice(nonce), hash))
			for _, indexed := range []bool{true, false} {
				factory, err := historyFactory.NewHistoryRepositoryFactory(&historyFactory.ArgsHistoryRepositoryFactory{
					SelfShardID: shard, Config: config.DbLookupExtensionsConfig{Enabled: indexed}, Store: store,
					Marshalizer: mar, Hasher: hasher, Uint64ByteSliceConverter: converter, DataPool: poolMock.NewPoolsHolderMock(),
				})
				require.NoError(t, err)
				history, err := factory.Create()
				require.NoError(t, err)
				if indexed {
					require.NoError(t, history.RecordBlock(hash, header, &block.Body{}, nil, nil, nil, nil))
					gotEpoch, err := history.GetEpochByHash(hash)
					require.NoError(t, err)
					require.Equal(t, epoch, gotEpoch)
				}
				args := createMockArgsAPIBlockProc()
				args.SelfShardID, args.Store, args.HistoryRepo = shard, store, history
				args.Marshalizer, args.Hasher, args.Uint64ByteSliceConverter = mar, hasher, converter
				args.RoundExclusionHandler = configured
				proc, err := CreateAPIBlockProcessor(args)
				require.NoError(t, err)
				byRound, err := proc.GetBlockByRound(round, api.BlockQueryOptions{})
				require.NoError(t, err)
				byHash, err := proc.GetBlockByHash(hash, api.BlockQueryOptions{})
				require.NoError(t, err)
				byNonce, err := proc.GetBlockByNonce(nonce, api.BlockQueryOptions{})
				require.NoError(t, err)
				for _, got := range []*api.Block{byRound, byHash, byNonce} {
					require.Equal(t, hex.EncodeToString(hash), got.Hash)
					require.Equal(t, shard, got.Shard)
					require.Equal(t, round, got.Round)
					require.Equal(t, nonce, got.Nonce)
					require.Equal(t, epoch, got.Epoch)
					require.Equal(t, "17", got.AccumulatedFees)
					require.Equal(t, "2", got.DeveloperFees)
					// The native display status is based on TEST ONLY local indices.
					// It is not a canonical phase or resubmission determination.
					require.Equal(t, BlockStatusOnChain, got.Status)
				}
			}
			retained, err := headStore.GetFromEpoch(hash, epoch)
			require.NoError(t, err)
			require.Equal(t, raw, retained)
		})
	}
}

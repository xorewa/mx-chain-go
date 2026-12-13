package drwa

import (
	"bytes"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This checks native DATA acquisition only. Canonical member selection, paid
// source ownership, and retention through last use remain separate gates.
func TestQualX55U01HistoricalNativeBodyRead(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	owner := &FinalityImport{args: ArgsFinalityImport{Hasher: hasher}}
	service, unit := qualX55U01FullHistory(t)

	raw := []byte("synthetic native miniblock DATA")
	hash := hasher.Compute(string(raw))
	require.NoError(t, unit.PutInEpoch(hash, raw, 3))
	read, err := owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.NoError(t, err)
	require.Equal(t, raw, read)
	read[0] ^= 1
	again, err := owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.NoError(t, err)
	require.Equal(t, raw, again, "returned bytes cannot alias native storage")

	_, err = owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw)-1)
	require.ErrorIs(t, err, ErrFinalityImport)
	wrong := bytes.Clone(hash)
	wrong[0] ^= 1
	_, err = owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, wrong, len(raw))
	require.Error(t, err)
	_, err = owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash[:len(hash)-1], len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	reads := 0
	selected := &qualSCRPayloadStorage{mini: &qualX55U01ExactStorer{qualSCRPayloadStorer: &qualSCRPayloadStorer{get: func(key []byte, epoch uint32) ([]byte, error) {
		reads++
		require.Equal(t, hash, key)
		if epoch != 3 {
			return nil, storage.ErrKeyNotFound
		}
		return raw, nil
	}}}}
	read, err = owner.readHistoricalRemoteBody(selected, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.NoError(t, err)
	require.Equal(t, raw, read)
	_, err = owner.readHistoricalRemoteBody(selected, dataRetriever.MiniBlockUnit, 4, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, 2, reads, "no fallback to another epoch")
	_, err = owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, 0)
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = (*FinalityImport)(nil).readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = (&FinalityImport{}).readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = owner.readHistoricalRemoteBody((*qualSCRPayloadStorage)(nil), dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)

	_, err = owner.readHistoricalRemoteBody(&qualSCRPayloadStorage{}, dataRetriever.TransactionUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = owner.readHistoricalRemoteBody(&qualSCRPayloadStorage{}, dataRetriever.ExecutionResultsUnit, 3, hash, len(raw))
	require.Error(t, err)
	_, err = owner.readHistoricalRemoteBody(&qualSCRPayloadStorage{}, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	for _, tc := range []struct {
		name string
		read func([]byte, uint32) ([]byte, error)
		want error
	}{
		{"physical-read-error", func([]byte, uint32) ([]byte, error) { return nil, storage.ErrDBIsClosed }, storage.ErrDBIsClosed},
		{"empty-body", func([]byte, uint32) ([]byte, error) { return nil, nil }, ErrFinalityImport},
		{"wrong-body", func([]byte, uint32) ([]byte, error) { return []byte("other native miniblock DATA"), nil }, ErrFinalityImport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &qualSCRPayloadStorage{mini: &qualX55U01ExactStorer{qualSCRPayloadStorer: &qualSCRPayloadStorer{get: tc.read}}}
			got, err := owner.readHistoricalRemoteBody(source, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, got)
		})
	}
}

type qualX55U01ExactStorer struct{ *qualSCRPayloadStorer }

func (s *qualX55U01ExactStorer) GetFromExactEpoch(key []byte, epoch uint32) ([]byte, error) {
	return s.get(key, epoch)
}

func qualX55U01FullHistory(t *testing.T) (*dataRetriever.ChainStorer, *pruning.FullHistoryPruningStorer) {
	t.Helper()
	stores := make(map[string]storage.Persister)
	var mu sync.Mutex
	epochs := pruning.EpochArgs{NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
	args := pruning.StorerArgs{
		PruningEnabled: true, Identifier: "synthetic-native-body", ShardCoordinator: mock.NewShardCoordinatorMock(0, 2),
		PathManager: &testscommon.PathManagerStub{}, CacheConf: storageunit.CacheConfig{Capacity: 10, Type: "LRU", Shards: 3},
		DbPath: "synthetic-native-body", PersisterFactory: &mock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
			mu.Lock()
			defer mu.Unlock()
			if stores[path] == nil {
				stores[path] = database.NewMemDB()
			}
			return stores[path], nil
		}}, EpochsData: epochs, Notifier: &mock.EpochStartNotifierStub{},
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{}, CustomDatabaseRemover: &testscommon.CustomDatabaseRemoverStub{},
		MaxBatchSize: 10, PersistersTracker: pruning.NewPersistersTracker(epochs), StateStatsHandler: disabled.NewStateStatistics(),
	}
	unit, err := pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{StorerArgs: args, NumOfOldActivePersisters: 5})
	require.NoError(t, err)
	service := dataRetriever.NewChainStorer()
	service.AddStorer(dataRetriever.MiniBlockUnit, unit)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	return service, unit
}

// The full-history native storer deliberately falls forward one epoch on a
// lookup miss. That availability behavior must not be mistaken for proof that
// the selected epoch's own physical unit contained the DATA body.
func TestQualX55U01SelectedEpochCannotBorrowNextEpochBody(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	owner := &FinalityImport{args: ArgsFinalityImport{Hasher: hasher}}
	service, unit := qualX55U01FullHistory(t)

	raw := []byte("synthetic native DATA only in epoch 4")
	hash := hasher.Compute(string(raw))
	require.NoError(t, unit.PutInEpoch(hash, raw, 4))
	fallback, err := unit.GetFromEpoch(hash, 3)
	require.NoError(t, err)
	require.Equal(t, raw, fallback, "native availability lookup must demonstrate next-epoch fallback")
	selected, err := owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 3, hash, len(raw))
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, selected, "selected epoch 3 must not borrow physical epoch 4 DATA")
	actual, err := owner.readHistoricalRemoteBody(service, dataRetriever.MiniBlockUnit, 4, hash, len(raw))
	require.NoError(t, err)
	require.Equal(t, raw, actual)
}

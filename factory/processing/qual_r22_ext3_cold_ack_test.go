package processing

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// The factory installs the actual witness owner. The fixture sets final block
// metadata on the native chain and calls its local settlement hook directly.
// It does not start a service, authenticate an operator, or produce an ACK.
func qualR22ColdRegistrationAckAnchor(t *testing.T, pcf *processComponentsFactory, owner *drwaMetaFinalityImport,
	service *dataRetriever.ChainStorer, chain data.ChainHandler, accounts state.AccountsAdapter, dir string, fullHistory bool,
) {
	t.Helper()
	candidate := pcf.drwaConfigurationCandidate
	epochs, rounds := candidate.ActivationInventory()
	supernovaEpoch, found := epochs["SupernovaEnableEpoch"]
	require.True(t, found)
	epoch := max(candidate.EnforcementEpoch(), supernovaEpoch)
	round, found := rounds[string(common.SupernovaRoundFlag)]
	require.True(t, found)
	require.NotZero(t, epoch)
	require.NoError(t, candidate.CheckEnforcedBlock(epoch, round))
	require.NoError(t, candidate.CheckEnforcedBlock(epoch, round+1))

	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	mar, hasher := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	headers, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.MetaBlockUnit, epoch)
	service.AddStorer(dataRetriever.MetaBlockUnit, headers)
	type anchor struct {
		header                  *block.MetaBlockV3
		hash, headerRaw, result []byte
	}
	publishHeader := func(nonce, atRound uint64) anchor {
		header := &block.MetaBlockV3{Epoch: epoch, Nonce: nonce, Round: atRound, ChainID: []byte(pcf.coreData.ChainID()),
			LastExecutionResult: &block.MetaExecutionResultInfo{}}
		headerRaw, marshalErr := mar.Marshal(header)
		require.NoError(t, marshalErr)
		hash := hasher.Compute(string(headerRaw))
		require.NoError(t, headers.Put(hash, headerRaw))
		raw, marshalErr := mar.Marshal(&block.MetaExecutionResult{
			ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: hash, HeaderNonce: nonce, HeaderRound: atRound, HeaderEpoch: epoch, RootHash: root,
			}},
		})
		require.NoError(t, marshalErr)
		return anchor{header: header, hash: hash, headerRaw: headerRaw, result: raw}
	}
	first, next := publishHeader(21, round), publishHeader(22, round+1)
	publishFinal := func(item anchor) {
		chain.SetFinalBlockInfo(item.header.Nonce, item.hash, root)
	}

	readFailure := &os.PathError{Op: "read", Path: "selected execution result", Err: os.ErrPermission}
	var failKey []byte
	var reads []string
	open := func() storage.Storer {
		return qualR22ColdExecutionResults(t, dir, epoch, fullHistory, func(path string, db storage.Persister) storage.Persister {
			return &qualR22ColdResultPersister{Persister: db, read: func(key []byte) ([]byte, error) {
				reads = append(reads, filepath.Base(path))
				if bytes.Equal(key, failKey) {
					return nil, readFailure
				}
				return db.Get(key)
			}}
		})
	}
	writer := open()
	writeErr := writer.PutInEpoch(first.hash, first.result, epoch)
	require.NoError(t, writer.Close())
	require.NoError(t, writeErr)
	physicalEpoch := uint32(0)
	if fullHistory {
		physicalEpoch = epoch
	}
	physicalPath := fmt.Sprint(physicalEpoch)
	require.FileExists(t, filepath.Join(dir, dataRetriever.ExecutionResultsUnit.String(), physicalPath, "CURRENT"))

	cold := open()
	service.AddStorer(dataRetriever.ExecutionResultsUnit, cold)
	if !fullHistory {
		raw, legacyErr := cold.GetFromEpoch(first.hash, epoch)
		require.EqualError(t, legacyErr, fmt.Sprintf("key %x not found in %s", first.hash, dataRetriever.ExecutionResultsUnit))
		require.Nil(t, raw)
		require.Empty(t, reads)
	}

	pins := owner.FinalityImport.EvidenceRetention().(*drwaFinalityEvidence).retention
	snapshot := func() []byte {
		raw, getErr := pins.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, getErr)
		return bytes.Clone(raw)
	}
	assertAccounts := func() {
		after, rootErr := accounts.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after)
		require.Equal(t, journal, accounts.JournalLen())
	}
	assertPair := func(item anchor) {
		require.Len(t, pins.entries, 2)
		headerRaw, readErr := pins.read(dataRetriever.MetaBlockUnit, epoch, item.hash)
		require.NoError(t, readErr)
		require.Equal(t, item.headerRaw, headerRaw)
		resultRaw, readErr := pins.read(dataRetriever.ExecutionResultsUnit, epoch, item.hash)
		require.NoError(t, readErr)
		require.Equal(t, item.result, resultRaw)
		assertAccounts()
	}
	require.Empty(t, pins.entries)
	publishFinal(first)
	require.NoError(t, owner.ReconcileDRWARegistrationAckRetention(), "settled V3 result must survive a cold writer reopen")
	require.Equal(t, []string{physicalPath}, reads)
	assertPair(first)
	retained := snapshot()

	publishFinal(next)
	reads = nil
	require.ErrorIs(t, owner.ReconcileDRWARegistrationAckRetention(), storage.ErrKeyNotFound)
	require.Equal(t, []string{physicalPath}, reads)
	require.Equal(t, retained, snapshot())
	assertPair(first)

	require.NoError(t, cold.PutInEpoch(next.hash, next.result, epoch))
	cold.ClearCache()
	failKey, reads = next.hash, nil
	err = owner.ReconcileDRWARegistrationAckRetention()
	require.ErrorIs(t, err, readFailure)
	require.NotErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, []string{physicalPath}, reads)
	require.Equal(t, retained, snapshot())
	assertPair(first)

	failKey, reads = nil, nil
	require.NoError(t, owner.ReconcileDRWARegistrationAckRetention())
	require.Equal(t, []string{physicalPath}, reads)
	assertPair(next)
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.ExecutionResultsUnit} {
		raw, readErr := pins.read(unit, epoch, first.hash)
		require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
		require.Nil(t, raw)
	}

	retained = snapshot()
	failKey, reads = next.hash, nil
	require.NoError(t, owner.ReconcileDRWARegistrationAckRetention())
	require.Empty(t, reads, "the durable anchor wins before any storage fallback")
	require.Equal(t, retained, snapshot())
	assertPair(next)
}

type qualR22ColdResultPersister struct {
	storage.Persister
	read func([]byte) ([]byte, error)
}

func (p *qualR22ColdResultPersister) Get(key []byte) ([]byte, error) {
	return p.read(key)
}

func qualR22ColdExecutionResults(t *testing.T, dir string, epoch uint32, fullHistory bool,
	wrap func(string, storage.Persister) storage.Persister,
) storage.Storer {
	t.Helper()
	epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 4, NumOfActivePersisters: 4}
	args := pruning.StorerArgs{
		PruningEnabled:   fullHistory,
		Identifier:       dataRetriever.ExecutionResultsUnit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 3),
		PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, epoch uint32, unit string) string {
			return filepath.Join(dir, unit, fmt.Sprint(epoch))
		}},
		CacheConf: storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
			db, err := database.NewLevelDB(path, 1, 1, 10, 0)
			if err != nil {
				return nil, err
			}
			return wrap(path, db), nil
		}},
		Notifier:   &storageMock.EpochStartNotifierStub{},
		EpochsData: epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return false }},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{},
		MaxBatchSize:           1, StateStatsHandler: disabled.NewStateStatistics(),
	}
	if fullHistory {
		storer, err := pruning.NewFullHistoryPruningStorer(pruning.FullHistoryStorerArgs{StorerArgs: args, NumOfOldActivePersisters: 1})
		require.NoError(t, err)
		return storer
	}
	storer, err := pruning.NewPruningStorer(args)
	require.NoError(t, err)
	return storer
}

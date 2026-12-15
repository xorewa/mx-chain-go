package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	storerMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func qualEvidenceDBConfig() config.DBConfig {
	return config.DBConfig{MaxBatchSize: 1, BatchDelaySeconds: 1, MaxOpenFiles: 10}
}

func qualEvidenceLimits() config.DRWAInitialProgrammeLimits {
	return config.DRWAInitialProgrammeLimits{RecordBytes: 256, AggregateBytes: 4096}
}

func qualEvidenceNativeStorer(t *testing.T, root string, unit dataRetriever.UnitType, epoch uint32) (*pruning.PruningStorer, epochStart.ActionHandler) {
	return qualEvidenceNativeStorerWithOpen(t, root, unit, epoch, nil)
}

func qualEvidenceNativeStorerWithPersister(t *testing.T, root string, unit dataRetriever.UnitType, epoch uint32,
	create func(string) (storage.Persister, error)) (*pruning.PruningStorer, epochStart.ActionHandler) {
	t.Helper()
	var handler epochStart.ActionHandler
	p, err := pruning.NewPruningStorer(qualEvidenceStorerArgs(root, unit, epoch, create, &handler))
	require.NoError(t, err)
	require.NotNil(t, handler)
	return p, handler
}

func qualEvidenceNativeStorerWithOpen(t *testing.T, root string, unit dataRetriever.UnitType, epoch uint32,
	opened func(string, error),
) (*pruning.PruningStorer, epochStart.ActionHandler) {
	t.Helper()
	create := func(path string) (storage.Persister, error) {
		db, err := database.NewLevelDB(path, 1, 1, 10, 0)
		if opened != nil {
			opened(path, err)
		}
		return db, err
	}
	return qualEvidenceNativeStorerWithPersister(t, root, unit, epoch, create)
}

func x10EvidenceWriterStorer(t *testing.T, root string, epoch uint32,
	create func(string) (storage.Persister, error)) (*pruning.DRWAWriterStorer, epochStart.ActionHandler) {
	t.Helper()
	if create == nil {
		create = func(path string) (storage.Persister, error) {
			return database.NewLevelDB(path, 1, 1, 10, 0)
		}
	}
	var handler epochStart.ActionHandler
	w, err := pruning.NewDRWAWriterStorer(qualEvidenceStorerArgs(root, dataRetriever.ExecutionResultsUnit, epoch, create, &handler), false, 0)
	require.NoError(t, err)
	require.NotNil(t, handler)
	return w, handler
}

func qualEvidenceStorerArgs(root string, unit dataRetriever.UnitType, epoch uint32,
	create func(string) (storage.Persister, error), handler *epochStart.ActionHandler) pruning.StorerArgs {
	epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
	return pruning.StorerArgs{
		PruningEnabled: true, Identifier: unit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 2),
		PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, epoch uint32, unit string) string {
			return filepath.Join(root, unit, fmt.Sprint(epoch))
		}},
		CacheConf:        storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: create},
		Notifier:         &storageMock.EpochStartNotifierStub{RegisterHandlerCalled: func(h epochStart.ActionHandler) { *handler = h }},
		EpochsData:       epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return true }},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return true }},
		MaxBatchSize:           1, StateStatsHandler: disabled.NewStateStatistics(),
	}
}

func TestQualSP222RetentionNativePruneAndColdReopen(t *testing.T) {
	root := t.TempDir()
	service := dataRetriever.NewChainStorer()
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	pins, err := openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	newSource := func(service dataRetriever.StorageService, pins *drwaFinalityEvidenceRetention) *drwaFinalityEvidence {
		return &drwaFinalityEvidence{
			headers: &pool.HeadersPoolStub{GetHeaderByHashCalled: func([]byte) (data.HeaderHandler, error) { return nil, storage.ErrKeyNotFound }},
			proofs:  &dataMock.ProofsPoolMock{GetProofCalled: func(uint32, []byte) (data.HeaderProofHandler, error) { return nil, storage.ErrKeyNotFound }},
			storage: service, marshaller: mar, hasher: hasher, retention: pins,
		}
	}
	source := newSource(service, pins)
	first, last := hasher.Compute("consumer one"), hasher.Compute("consumer two")
	encode := func(v interface{}) []byte {
		raw, e := mar.Marshal(v)
		require.NoError(t, e)
		return raw
	}
	sh := &block.HeaderV3{ShardID: 0, Epoch: 0, Nonce: 33, Round: 43, LastExecutionResult: &block.ExecutionResultInfo{}}
	mh := &block.MetaBlockV3{Epoch: 0, Nonce: 34, Round: 44, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	sraw, mraw := encode(sh), encode(mh)
	shash, mhash := hasher.Compute(string(sraw)), hasher.Compute(string(mraw))
	proof := &block.HeaderProof{HeaderHash: shash, HeaderNonce: sh.Nonce, HeaderRound: sh.Round, AggregatedSignature: []byte("native test proof")}
	rawResult := encode(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: shash, HeaderNonce: sh.Nonce, HeaderRound: sh.Round}})
	type record struct {
		unit      dataRetriever.UnitType
		hash, raw []byte
	}
	records := []record{
		{dataRetriever.BlockHeaderUnit, shash, sraw},
		{dataRetriever.MetaBlockUnit, mhash, mraw},
		{dataRetriever.ProofsUnit, shash, encode(proof)},
		{dataRetriever.ExecutionResultsUnit, shash, rawResult},
	}
	ordinary := hasher.Compute("unpinned native item")
	for _, r := range records {
		storer, handler := qualEvidenceNativeStorer(t, root, r.unit, 0)
		service.AddStorer(r.unit, storer)
		// Explicit creation-owner hook, invoked before the native writer
		// publishes its exact record. Register both consumers atomically.
		shard := uint32(0)
		if r.unit == dataRetriever.MetaBlockUnit {
			shard = core.MetachainShardId
		}
		require.NoError(t, source.RetainNativeRecord(r.unit, shard, 0, r.hash, r.raw, last, first))
		require.NoError(t, storer.PutInEpoch(r.hash, r.raw, 0))
		require.NoError(t, storer.PutInEpoch(ordinary, []byte("ordinary"), 0))
		for ep := uint32(1); ep <= 4; ep++ {
			handler.EpochStartAction(&block.Header{Epoch: ep})
			// The native notifier asynchronously opens the next epoch.
			// Wait for that file before closing/reopening the storer.
			next := filepath.Join(root, r.unit.String(), fmt.Sprint(ep+1), "CURRENT")
			require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
		}
		storer.ClearCache()
		_, err = storer.GetFromEpoch(ordinary, 0)
		require.Error(t, err, "ordinary pruning unchanged")
		_, err = storer.GetFromEpoch(r.hash, 0)
		require.Error(t, err, "native epoch record was actually pruned; the retained exact copy must be used")
		require.NoFileExists(t, filepath.Join(root, r.unit.String(), "0", "CURRENT"))
	}
	require.Len(t, pins.entries, 4)
	require.NoError(t, service.CloseAll())

	service = dataRetriever.NewChainStorer()
	pins, err = openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	source = newSource(service, pins)
	for _, r := range records {
		storer, _ := qualEvidenceNativeStorer(t, root, r.unit, 4)
		service.AddStorer(r.unit, storer)
		require.NoError(t, source.ReleaseNativeRecord(r.unit, r.hash, first))
	}
	gotSh, err := source.Header(0, shash)
	require.NoError(t, err)
	require.Equal(t, sraw, encode(gotSh))
	gotMh, err := source.Header(core.MetachainShardId, mhash)
	require.NoError(t, err)
	require.Equal(t, mraw, encode(gotMh))
	gotProof, err := source.Proof(0, shash)
	require.NoError(t, err)
	require.Equal(t, encode(proof), encode(gotProof))
	gotResult, err := source.ExecutionResult(shash, 0)
	require.NoError(t, err)
	require.Equal(t, rawResult, gotResult)
	_, err = source.ExecutionResult(shash, 1)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	for _, r := range records {
		require.ErrorIs(t, source.ReleaseNativeRecord(r.unit, r.hash, ordinary), drwa.ErrFinalityImport)
		require.NoError(t, source.ReleaseNativeRecord(r.unit, r.hash, last))
	}
	require.Empty(t, pins.entries)
	require.NoError(t, service.CloseAll())
	service = dataRetriever.NewChainStorer()
	pins, err = openDRWAFinalityEvidenceRetention(service, root, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	require.Empty(t, pins.entries)
	source = newSource(service, pins)
	for _, r := range records {
		storer, _ := qualEvidenceNativeStorer(t, root, r.unit, 4)
		service.AddStorer(r.unit, storer)
	}
	_, err = source.Header(0, shash)
	require.Error(t, err)
	_, err = source.Header(core.MetachainShardId, mhash)
	require.Error(t, err)
	_, err = source.Proof(0, shash)
	require.Error(t, err)
	_, err = source.ExecutionResult(shash, 0)
	require.Error(t, err)
	require.NoError(t, service.CloseAll())
}

func TestQualSP222RetentionBoundAndExactReferences(t *testing.T) {
	var raw []byte
	var writes int
	s := &storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) {
		if raw == nil {
			return nil, storage.ErrKeyNotFound
		}
		return bytes.Clone(raw), nil
	}, PutCalled: func(_, b []byte) error { raw = bytes.Clone(b); writes++; return nil }}
	p, err := newDRWAFinalityEvidenceRetention(s, 2, 2, 220, true)
	require.NoError(t, err)
	u, v, x := []byte("aa"), []byte("bb"), []byte("cc")
	a, b, c := []byte("01"), []byte("02"), []byte("03")
	record := []byte("record")
	require.NoError(t, p.retain(dataRetriever.ProofsUnit, 1, b, record, v, u))
	require.NoError(t, p.retain(dataRetriever.BlockHeaderUnit, 1, a, record, u))
	require.Len(t, p.entries, 2)
	require.LessOrEqual(t, len(raw), 220)
	old := bytes.Clone(raw)
	count := writes
	require.NoError(t, p.retain(dataRetriever.ProofsUnit, 9, b, record, u, v))
	require.Equal(t, count, writes)
	require.Error(t, p.retain(dataRetriever.MetaBlockUnit, 1, c, record, u))
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, b, []byte("other"), u))
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, b, record, []byte("invalid")))
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, b, record))
	require.Error(t, p.retain(dataRetriever.TransactionUnit, 1, b, record, u))
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, []byte("invalid"), record, u))
	require.Equal(t, old, raw)
	require.NoError(t, p.release(dataRetriever.ProofsUnit, b, u))
	got, err := p.read(dataRetriever.ProofsUnit, 0, b)
	require.NoError(t, err)
	got[0] ^= 1
	got, err = p.read(dataRetriever.ProofsUnit, 0, b)
	require.NoError(t, err)
	require.Equal(t, record, got)
	require.Error(t, p.release(dataRetriever.ProofsUnit, b, x))
	require.Error(t, p.release(dataRetriever.TransactionUnit, b, v))
	require.Error(t, p.release(dataRetriever.ProofsUnit, []byte("bad"), v))
	require.Error(t, p.release(dataRetriever.ProofsUnit, c, v))
	require.NoError(t, p.release(dataRetriever.ProofsUnit, b, v))
	require.NoError(t, p.release(dataRetriever.BlockHeaderUnit, a, u))
	require.Equal(t, []byte("[]"), raw)
	require.NoError(t, p.retain(dataRetriever.ExecutionResultsUnit, 5, a, record, u))
	require.Error(t, p.retain(dataRetriever.ExecutionResultsUnit, 6, a, record, u))
	_, err = p.read(dataRetriever.ExecutionResultsUnit, 6, a)
	require.Error(t, err)
	require.NoError(t, p.release(dataRetriever.ExecutionResultsUnit, a, u))
	old = bytes.Clone(raw)
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, b, bytes.Repeat([]byte{1}, 200), u))
	require.Equal(t, old, raw, "serialized bytes, not only payload, are budgeted")
	// The exact serialized upper edge can be computed and rerun.
	require.NoError(t, p.retain(dataRetriever.ProofsUnit, 1, b, record, u))
	size := len(raw)
	p.maxBytes = size
	require.Error(t, p.retain(dataRetriever.ProofsUnit, 1, b, record, v))
	require.Len(t, raw, size)
	require.NoError(t, p.release(dataRetriever.ProofsUnit, b, u))
}

func TestQualSP222RetentionRefusesBadRestartAndWriteFailure(t *testing.T) {
	fail := errors.New("native write failure")
	absent := &storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }}
	_, err := newDRWAFinalityEvidenceRetention(absent, 2, 3, 1000, false)
	require.Error(t, err)
	_, err = newDRWAFinalityEvidenceRetention(nil, 2, 3, 1000, true)
	require.Error(t, err)
	_, err = newDRWAFinalityEvidenceRetention(&storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, fail }}, 2, 3, 1000, true)
	require.ErrorIs(t, err, fail)
	_, err = newDRWAFinalityEvidenceRetention(&storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return []byte("[]"), nil }}, 2, 3, 1000, true)
	require.Error(t, err)
	good := finalityEvidencePin{Unit: dataRetriever.ExecutionResultsUnit, Hash: []byte("aa"), Record: []byte("native"), Consumers: [][]byte{[]byte("01"), []byte("02")}}
	encode := func(v interface{}) []byte { b, e := json.Marshal(v); require.NoError(t, e); return b }
	badUnit, badHash, badRecord, badRefs, badOrder, badRef := good, good, good, good, good, good
	badUnit.Unit = dataRetriever.TransactionUnit
	badHash.Hash = []byte("bad")
	badRecord.Record = nil
	badRefs.Consumers = nil
	badOrder.Consumers = [][]byte{[]byte("02"), []byte("01")}
	badRef.Consumers = [][]byte{[]byte("x")}
	for _, bad := range [][]byte{nil, []byte("x"), []byte("null"), []byte(" []"), bytes.Repeat([]byte{1}, 1001),
		encode([]finalityEvidencePin{badUnit}), encode([]finalityEvidencePin{badHash}), encode([]finalityEvidencePin{badRecord}),
		encode([]finalityEvidencePin{badRefs}), encode([]finalityEvidencePin{badOrder}), encode([]finalityEvidencePin{badRef}),
		encode([]finalityEvidencePin{good, good}), encode([]finalityEvidencePin{good, good, good, good})} {
		s := &storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return bad, nil }}
		_, err = newDRWAFinalityEvidenceRetention(s, 2, 3, 1000, false)
		require.Error(t, err)
	}
	s := &storerMock.StorerStub{GetCalled: func([]byte) ([]byte, error) { return encode([]finalityEvidencePin{good}), nil }, PutCalled: func([]byte, []byte) error { return fail }}
	p, err := newDRWAFinalityEvidenceRetention(s, 2, 3, 1000, false)
	require.NoError(t, err)
	require.ErrorIs(t, p.release(dataRetriever.ExecutionResultsUnit, []byte("aa"), []byte("01")), fail)
	require.ErrorIs(t, p.retain(dataRetriever.ProofsUnit, 0, []byte("aa"), []byte("data"), []byte("01")), fail)
	_, err = p.read(dataRetriever.ExecutionResultsUnit, 0, []byte("aa"))
	require.ErrorIs(t, err, fail)
	require.ErrorIs(t, p.release(dataRetriever.ExecutionResultsUnit, []byte("aa"), []byte("02")), fail)
}

func TestQualSP222RetentionInstallModeAndBounds(t *testing.T) {
	root := t.TempDir()
	limits, cfg := qualEvidenceLimits(), qualEvidenceDBConfig()
	service := dataRetriever.NewChainStorer()
	_, err := openDRWAFinalityEvidenceRetention(nil, root, cfg, 32, limits, true)
	require.Error(t, err)
	_, err = openDRWAFinalityEvidenceRetention(service, "relative", cfg, 32, limits, true)
	require.Error(t, err)
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 0, limits, true)
	require.Error(t, err)
	bad := cfg
	bad.MaxBatchSize = 2
	_, err = openDRWAFinalityEvidenceRetention(service, root, bad, 32, limits, true)
	require.Error(t, err)
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 32, config.DRWAInitialProgrammeLimits{}, true)
	require.Error(t, err)
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 32, limits, false)
	require.Error(t, err)
	path := filepath.Join(root, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String())
	require.NoError(t, os.Symlink(t.TempDir(), path))
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 32, limits, true)
	require.Error(t, err)
	require.NoError(t, os.Remove(path))
	_, err = openDRWAFinalityEvidenceRetention(service, filepath.Join(root, "missing"), cfg, 32, limits, true)
	require.Error(t, err)
	pins, err := openDRWAFinalityEvidenceRetention(service, root, cfg, 32, limits, true)
	require.NoError(t, err)
	require.Equal(t, 8, pins.maxEntries)
	require.Equal(t, 4096, pins.maxBytes)
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 32, limits, true)
	require.Error(t, err)
	_, err = openDRWAFinalityEvidenceRetention(service, root, cfg, 32, limits, false)
	require.Error(t, err)
	// The actual native DB refuses a second open from another service.
	_, err = openDRWAFinalityEvidenceRetention(dataRetriever.NewChainStorer(), root, cfg, 32, limits, false)
	require.Error(t, err)
	require.NoError(t, service.CloseAll())
	// A present DB with missing durable identity is not a fresh node.
	db, err := database.NewLevelDB(path, 1, 1, 10, 0)
	require.NoError(t, err)
	require.NoError(t, db.Remove([]byte(finalityRetentionKey)))
	require.NoError(t, db.Close())
	_, err = openDRWAFinalityEvidenceRetention(dataRetriever.NewChainStorer(), root, cfg, 32, limits, false)
	require.Error(t, err)
}

func TestQualSP222RetentionAdapterDoesNotFallbackOnRetentionFailure(t *testing.T) {
	source := &drwaFinalityEvidence{}
	require.Error(t, source.RetainNativeRecord(dataRetriever.ProofsUnit, 0, 0, []byte("aa"), []byte("raw"), []byte("bb")))
	require.Error(t, source.ReleaseNativeRecord(dataRetriever.ProofsUnit, []byte("aa"), []byte("bb")))
	failure := errors.New("durable failure")
	source.retention = &drwaFinalityEvidenceRetention{failure: failure}
	_, err := source.Header(0, []byte("aa"))
	require.ErrorIs(t, err, failure)
	_, err = source.Proof(0, []byte("aa"))
	require.ErrorIs(t, err, failure)
	_, err = source.ExecutionResult([]byte("aa"), 0)
	require.ErrorIs(t, err, failure)
	source.marshaller = &marshal.GogoProtoMarshalizer{}
	source.retention = &drwaFinalityEvidenceRetention{
		entries: []finalityEvidencePin{{Unit: dataRetriever.ProofsUnit, Hash: []byte("aa"), Record: []byte{0xff}}}}
	_, err = source.Proof(0, []byte("aa"))
	require.Error(t, err)
}

func TestQualSP222RetentionRejectsWrongNativeWriterIdentity(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	hash := blake2b.NewBlake2b()
	pins, err := newDRWAFinalityEvidenceRetention(&storerMock.StorerStub{
		GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound },
	}, hash.Size(), 4, 4096, true)
	require.NoError(t, err)
	src := &drwaFinalityEvidence{marshaller: mar, hasher: hash, retention: pins}
	consumer, origin := hash.Compute("consumer"), hash.Compute("origin")
	encode := func(v interface{}) []byte { b, e := mar.Marshal(v); require.NoError(t, e); return b }
	header := encode(&block.HeaderV3{ShardID: 1, Epoch: 6, Nonce: 8, LastExecutionResult: &block.ExecutionResultInfo{}})
	headerHash := hash.Compute(string(header))
	proof := encode(&block.HeaderProof{HeaderHash: headerHash, HeaderShardId: 1})
	result := encode(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: origin, HeaderEpoch: 6}})
	for _, tc := range []struct {
		unit         dataRetriever.UnitType
		shard, epoch uint32
		hash, raw    []byte
	}{
		{dataRetriever.BlockHeaderUnit, 1, 6, origin, header},
		{dataRetriever.BlockHeaderUnit, 2, 6, headerHash, header},
		{dataRetriever.BlockHeaderUnit, core.MetachainShardId, 6, headerHash, header},
		{dataRetriever.BlockHeaderUnit, 1, 6, hash.Compute(string([]byte{0xff})), []byte{0xff}},
		{dataRetriever.ProofsUnit, 1, 6, origin, proof},
		{dataRetriever.ProofsUnit, 2, 6, headerHash, proof},
		{dataRetriever.ProofsUnit, 1, 6, headerHash, []byte{0xff}},
		{dataRetriever.ExecutionResultsUnit, 1, 7, origin, result},
		{dataRetriever.ExecutionResultsUnit, 1, 6, headerHash, result},
		{dataRetriever.ExecutionResultsUnit, 1, 6, origin, []byte{0xff}},
		{dataRetriever.TransactionUnit, 1, 6, origin, result},
		{dataRetriever.ExecutionResultsUnit, 1, 6, []byte("short"), result},
	} {
		require.Error(t, src.RetainNativeRecord(tc.unit, tc.shard, tc.epoch, tc.hash, tc.raw, consumer))
		require.Empty(t, pins.entries)
	}
	metaResult := encode(&block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: origin, HeaderEpoch: 6}}})
	require.NoError(t, src.RetainNativeRecord(dataRetriever.ExecutionResultsUnit, core.MetachainShardId, 6, origin, metaResult, consumer))
	require.NoError(t, src.ReleaseNativeRecord(dataRetriever.ExecutionResultsUnit, origin, consumer))
}

type qualDurableReplayStorage struct {
	dataRetriever.StorageService
	available bool
	get       func(dataRetriever.UnitType, []byte) ([]byte, error)
}

func (s *qualDurableReplayStorage) HasDRWADurableReplayHistory() bool {
	return s.available
}

func (s *qualDurableReplayStorage) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if s.get != nil {
		return s.get(unit, key)
	}
	return s.StorageService.Get(unit, key)
}

func TestQualSP222RetainedMetaHeaderUsesOnlyAuthenticatedDurableFallback(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	var source *drwaFinalityEvidence
	hash := hasher.Compute("absent")
	_, err := source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	source = &drwaFinalityEvidence{marshaller: mar, hasher: hasher}
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	pins, err := newDRWAFinalityEvidenceRetention(&storerMock.StorerStub{
		GetCalled: func([]byte) ([]byte, error) { return nil, storage.ErrKeyNotFound },
	}, hasher.Size(), 4, 4096, true)
	require.NoError(t, err)
	source.retention = pins
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	meta := &block.MetaBlockV3{Nonce: 30, Round: 31, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := mar.Marshal(meta)
	require.NoError(t, err)
	hash = hasher.Compute(string(raw))
	plain := &storerMock.ChainStorerStub{GetCalled: func(dataRetriever.UnitType, []byte) ([]byte, error) {
		return raw, nil
	}}
	source.storage = plain
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "ordinary storage cannot satisfy permanent restart retention")
	durable := &qualDurableReplayStorage{StorageService: plain}
	source.storage = durable
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "an unavailable marker cannot authorize fallback")
	durable.available = true
	got, err := source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got[0] ^= 1
	got, err = source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	durable.get = func(dataRetriever.UnitType, []byte) ([]byte, error) { return []byte("corrupt"), nil }
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	durable.get = func(dataRetriever.UnitType, []byte) ([]byte, error) { return nil, storage.ErrKeyNotFound }
	_, err = source.RetainedMetaHeader(hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	source.storage = nil
	require.NoError(t, source.RetainNativeRecord(dataRetriever.MetaBlockUnit, core.MetachainShardId, 0, hash, raw, hasher.Compute("consumer")))
	got, err = source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got[0] ^= 1
	got, err = source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}

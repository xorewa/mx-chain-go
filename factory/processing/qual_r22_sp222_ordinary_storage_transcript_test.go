package processing

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

type r22OrdinaryStorageRecord struct {
	unit      dataRetriever.UnitType
	header    data.HeaderHandler
	hash, raw []byte
}

type r22OrdinaryStorageSnapshot struct {
	Unit                       string
	Hash, Initial, AfterWindow []byte
	PrunedError                string
}

// Same ordinary native storage inputs on the pinned upstream and the
// installed factory. These are storage metadata, not admitted proofs.
func r22OrdinaryStorageRecords(t *testing.T) []r22OrdinaryStorageRecord {
	t.Helper()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	shard := &block.HeaderV3{ShardID: 1, Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	meta := &block.MetaBlockV3{Nonce: 1, Round: 2, TimestampMs: 1000, LastExecutionResult: &block.MetaExecutionResultInfo{}}
	shardRaw, metaRaw := encode(shard), encode(meta)
	shardHash, metaHash := hasher.Compute(string(shardRaw)), hasher.Compute(string(metaRaw))
	return []r22OrdinaryStorageRecord{
		{dataRetriever.BlockHeaderUnit, shard, shardHash, shardRaw},
		{dataRetriever.MetaBlockUnit, meta, metaHash, metaRaw},
		{dataRetriever.ProofsUnit, shard, shardHash, encode(&block.HeaderProof{HeaderHash: shardHash, HeaderShardId: 1, HeaderNonce: 1, HeaderRound: 2})},
		{dataRetriever.ExecutionResultsUnit, shard, shardHash, encode(&block.ExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: shardHash, HeaderNonce: 1, HeaderRound: 2, GasUsed: 13},
			AccumulatedFees:     big.NewInt(31), DeveloperFees: big.NewInt(3),
		})},
	}
}

// The epoch callback advances and prunes synchronously, then starts the next
// persister on a worker. Observe that worker's actual Open result and join
// the storer lock before cleanup, even if the fixture's deadline expires.
type r22ObservedStorage struct {
	store   *pruning.PruningStorer
	handler epochStart.ActionHandler
	next    atomic.Pointer[string]
	opened  chan error
}

func r22NewObservedStorage(t *testing.T, dir string, unit dataRetriever.UnitType, epoch uint32) *r22ObservedStorage {
	t.Helper()
	p := &r22ObservedStorage{opened: make(chan error, 1)}
	p.store, p.handler = qualEvidenceNativeStorerWithOpen(t, dir, unit, epoch, func(path string, err error) {
		if next := p.next.Load(); next != nil && *next == path {
			p.opened <- err
		}
	})
	return p
}

func (p *r22ObservedStorage) advance(t *testing.T, dir string, unit dataRetriever.UnitType, epoch uint32) {
	t.Helper()
	next := filepath.Join(dir, unit.String(), fmt.Sprint(epoch+1))
	p.next.Store(&next)
	p.handler.EpochStartAction(&block.Header{Epoch: epoch})
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()

	var openErr error
	select {
	case openErr = <-p.opened:
	case <-timer.C:
		// A failed assertion must still let the in-flight native open return
		// before TempDir or the service's cleanup can touch its files.
		<-p.opened
		_, _ = p.store.GetOldestEpoch()
		t.Fatalf("next epoch persister %d did not finish within the fixture deadline", epoch+1)
	}
	p.next.Store(nil)
	_, err := p.store.GetOldestEpoch() // takes the worker's write lock after it installs the persister
	require.NoError(t, err)
	require.NoError(t, openErr)
	require.FileExists(t, filepath.Join(next, "CURRENT"))
}

// Run the actual native ChainStorer writers, epoch readback and pruning.
// A classified installation may observe the same bytes before publication;
// a window release is independent of native storage lifetime.
func r22OrdinaryStorageTranscript(t *testing.T, dir string, service *dataRetriever.ChainStorer,
	pin func(r22OrdinaryStorageRecord), release func()) []r22OrdinaryStorageSnapshot {
	t.Helper()
	records := r22OrdinaryStorageRecords(t)
	stores := make(map[dataRetriever.UnitType]*r22ObservedStorage)
	snapshot := make([]r22OrdinaryStorageSnapshot, 0, len(records))
	for _, r := range records {
		p, ok := stores[r.unit]
		if !ok {
			p = r22NewObservedStorage(t, dir, r.unit, 0)
			service.AddStorer(r.unit, p.store)
			stores[r.unit] = p
		}
		if pin != nil {
			pin(r)
		}
		if r.unit == dataRetriever.ExecutionResultsUnit {
			require.NoError(t, p.store.PutInEpoch(r.hash, r.raw, r.header.GetEpoch()))
		} else {
			require.NoError(t, service.Put(r.unit, r.hash, r.raw))
		}
		raw, err := p.store.GetFromEpoch(r.hash, r.header.GetEpoch())
		require.NoError(t, err)
		require.Equal(t, r.raw, raw)
		snapshot = append(snapshot, r22OrdinaryStorageSnapshot{Unit: r.unit.String(), Hash: r.hash, Initial: raw})
	}
	if release != nil {
		release()
	}
	for i, r := range records {
		p := stores[r.unit]
		raw, err := p.store.GetFromEpoch(r.hash, r.header.GetEpoch())
		require.NoError(t, err)
		require.Equal(t, snapshot[i].Initial, raw)
		snapshot[i].AfterWindow = raw
	}
	for _, r := range records {
		p := stores[r.unit]
		for epoch := uint32(1); epoch <= 4; epoch++ {
			p.advance(t, dir, r.unit, epoch)
		}
		p.store.ClearCache()
		require.NoFileExists(t, filepath.Join(dir, r.unit.String(), "0", "CURRENT"))
	}
	for i, r := range records {
		_, err := stores[r.unit].store.GetFromEpoch(r.hash, r.header.GetEpoch())
		require.Error(t, err)
		snapshot[i].PrunedError = err.Error()
	}
	return snapshot
}

func r22WriteOrdinaryStorageTranscript(t *testing.T, snapshot []r22OrdinaryStorageSnapshot) {
	t.Helper()
	if path := os.Getenv("R22_SP222_ORDINARY_STORAGE_TRANSCRIPT"); path != "" {
		encoded, err := json.Marshal(snapshot)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, encoded, 0600))
	}
}

func TestQualR22SP222OrdinaryNativeStorageTranscript(t *testing.T) {
	// The three-second deadline measures stalled test work. Real filesystem
	// scheduling cannot advance the bubble's clock while an open is in flight.
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		service := dataRetriever.NewChainStorer()
		t.Cleanup(func() {
			require.NoError(t, service.CloseAll())
			// Pinned LevelDB Close signals its allocator drain, which can
			// wait one logical second for a returned buffer before exiting.
			time.Sleep(time.Second)
			synctest.Wait()
		})
		r22WriteOrdinaryStorageTranscript(t, r22OrdinaryStorageTranscript(t, dir, service, nil, nil))
	})
}

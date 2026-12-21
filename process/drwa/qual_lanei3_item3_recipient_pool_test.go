package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// laneI3EmptyResultPools has no unsigned-transaction shard store yet
// (shardedData.ShardDataStore returns nil before the first entry).
type laneI3EmptyResultPools struct {
	dataRetriever.PoolsHolder
}

func (p *laneI3EmptyResultPools) UnsignedTransactions() dataRetriever.ShardedDataCacherNotifier {
	return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher { return nil }}
}

// laneI3RecipientPools misses every result or miniblock Peek (TEST ONLY:
// this node's pools without the member).
type laneI3RecipientPools struct {
	dataRetriever.PoolsHolder
	resultMiss, miniMiss bool
}

func (p *laneI3RecipientPools) UnsignedTransactions() dataRetriever.ShardedDataCacherNotifier {
	if !p.resultMiss {
		return p.PoolsHolder.UnsignedTransactions()
	}
	return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
		return &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return nil, false }}
	}}
}

func (p *laneI3RecipientPools) MiniBlocks() storage.Cacher {
	if !p.miniMiss {
		return p.PoolsHolder.MiniBlocks()
	}
	return &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return nil, false }}
}

// laneI3UnwiredPools lacks the unsigned-transaction pool, or with minis the
// miniblock pool, that every shard data pool provides.
type laneI3UnwiredPools struct {
	dataRetriever.PoolsHolder
	minis bool
}

func (p *laneI3UnwiredPools) UnsignedTransactions() dataRetriever.ShardedDataCacherNotifier {
	return nil
}

func (p *laneI3UnwiredPools) MiniBlocks() storage.Cacher {
	if p.minis {
		return nil
	}
	return p.PoolsHolder.MiniBlocks()
}

// Lane I item 3 (Y02 High 1): the registry delta reads the executing block's
// incoming SCR miniblock and the SCR itself from this node's data pools,
// through the real DRWARegistryDelta built-in (sourceOrigin). A pool is this
// node's cache: a result not yet in it is pending (block-failing, retried;
// upstream re-requests B's results at each attempt), a miniblock miss or an
// entry that is not B's hash-bound member is node-local, and an unwired
// pool is configuration. None is the delta's public refusal. A refusal of
// the hash-bound content stays public.
func TestQualLaneI3Item3RegistryDeltaPoolClasses(t *testing.T) {
	w, b, in := r17RegistryCoverageWorld(t)
	w.beginRegistry(b)
	root, journal := w.root(), w.store.JournalLen()
	call := func(name string, class vm.DRWAErrorClass) error {
		t.Helper()
		out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
		require.Nil(t, out, name)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
		require.ErrorIs(t, err, ErrFinalityImport, "%s: the cause is kept", name)
		require.Equal(t, class, vm.ClassOfDRWAError(err), name)
		require.Equal(t, journal, w.store.JournalLen(), name)
		require.Equal(t, root, w.root(), name)
		return err
	}
	cacheID := process.ShardCacherIdentifier(core.MetachainShardId, 0)
	results := w.pool.UnsignedTransactions().ShardDataStore(cacheID)
	require.NotNil(t, results)
	scr, ok := results.Peek(in.CurrentTxHash)
	require.True(t, ok)

	// Pending: the result is not (yet) in this node's pool.
	results.Remove(in.CurrentTxHash)
	err := call("result not in pool", vm.DRWAPending)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient smart contract result not in this node's pool")
	results.Put(in.CurrentTxHash, scr, scr.(*smartContractResult.SmartContractResult).Size())

	// Pending: no shard store of the pair exists yet.
	pools := w.imp.args.RecipientPools
	w.imp.args.RecipientPools = &laneI3EmptyResultPools{PoolsHolder: pools}
	err = call("no result shard store", vm.DRWAPending)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "shard store")
	// Configuration: the pool itself is not wired.
	w.imp.args.RecipientPools = &laneI3UnwiredPools{PoolsHolder: pools}
	err = call("result pool unwired", vm.DRWANodeLocal)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient smart contract result pool")
	w.imp.args.RecipientPools = &laneI3UnwiredPools{PoolsHolder: pools, minis: true}
	err = call("miniblock pool unwired", vm.DRWANodeLocal)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient miniblock pool")
	w.imp.args.RecipientPools = pools

	// Node-local: the entry under the result's hash is not that result.
	other := *scr.(*smartContractResult.SmartContractResult)
	other.Nonce++
	replace := func(cache storage.Cacher, key []byte, value interface{}, size int) {
		t.Helper()
		cache.Remove(key)
		cache.Put(key, value, size)
		got, ok := cache.Peek(key)
		require.True(t, ok)
		require.Equal(t, value, got)
	}
	replace(results, in.CurrentTxHash, &other, other.Size())
	err = call("result entry bytes", vm.DRWANodeLocal)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient pool smart contract result entry bytes")
	replace(results, in.CurrentTxHash, "not a result", 1)
	call("result entry type", vm.DRWANodeLocal)
	replace(results, in.CurrentTxHash, scr, scr.(*smartContractResult.SmartContractResult).Size())

	// Node-local: B's hash-bound miniblock is not in this node's pool, and no
	// block retry requests it again.
	miniHash := b.(*block.HeaderV3).MiniBlockHeaders[0].Hash
	mini, ok := w.pool.MiniBlocks().Peek(miniHash)
	require.True(t, ok)
	w.pool.MiniBlocks().Remove(miniHash)
	err = call("miniblock not in pool", vm.DRWANodeLocal)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient pool miniblock miss")
	replace(w.pool.MiniBlocks(), miniHash, "not a miniblock", 1)
	call("miniblock entry type", vm.DRWANodeLocal)
	changed := *mini.(*block.MiniBlock)
	changed.Reserved = []byte{1}
	replace(w.pool.MiniBlocks(), miniHash, &changed, changed.Size())
	err = call("miniblock entry bytes", vm.DRWANodeLocal)
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "recipient pool miniblock entry bytes")
	replace(w.pool.MiniBlocks(), miniHash, mini, mini.(*block.MiniBlock).Size())

	// Deterministic: the admitted evidence bound (a protocol constant) over
	// the hash-bound content stays the delta's public refusal.
	saved := w.imp.args.RecipientEvidenceBytes
	w.imp.args.RecipientEvidenceBytes = len(in.CurrentTxHash) + 1
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	// The same bound reached exactly at the result's bytes, after B and its
	// miniblock were charged: the member read's own content refusal.
	_, raw, _, err := w.imp.executingBlock()
	require.NoError(t, err)
	miniRaw, err := w.imp.args.Marshaller.Marshal(mini)
	require.NoError(t, err)
	scrRaw, err := w.imp.args.Marshaller.Marshal(scr)
	require.NoError(t, err)
	// The bound reached at the miniblock's own bytes: its content refusal.
	w.imp.args.RecipientEvidenceBytes = len(raw) + len(in.CurrentTxHash) + len(miniHash) + len(miniRaw) - 1
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	w.imp.args.RecipientEvidenceBytes = len(raw) + len(in.CurrentTxHash) + len(miniHash) + len(miniRaw) + len(scrRaw) - 1
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	w.imp.args.RecipientEvidenceBytes++
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Nil(t, out)
	// The result fits; the metachain evidence that follows does not.
	require.NotErrorIs(t, err, ErrInvalidRegistryDelta, "past the member read")
	require.ErrorIs(t, err, ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	w.imp.args.RecipientEvidenceBytes = saved

	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(b)
}

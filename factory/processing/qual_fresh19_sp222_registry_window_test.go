package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualFresh19SP222RegistryWindowRetentionColdReopen(t *testing.T) {
	const validity = uint64(596000)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	dir := t.TempDir()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	registry := &block.HeaderV3{Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	ordinary := &block.HeaderV3{Nonce: 14, Round: 20, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	hash, other := hasher.Compute(string(encode(registry))), hasher.Compute(string(encode(ordinary)))
	root := hasher.Compute("labelled synthetic settled account root")
	frontier := &block.HeaderV3{Nonce: 150, Round: 151, Epoch: 4, TimestampMs: 1000 + validity + 1,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 149, HeaderHash: hasher.Compute("labelled synthetic last result"), RootHash: root}}}
	frontierHash := hasher.Compute(string(encode(frontier)))
	selected := frontierHash
	selectedNonce := frontier.Nonce
	available, confirmed := true, true
	readers := 0
	open := func(fresh bool) (*drwaFinalityEvidence, *dataRetriever.ChainStorer) {
		t.Helper()
		service := dataRetriever.NewChainStorer()
		pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), fresh)
		require.NoError(t, err)
		e := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags(),
			history: &nativeAcceptedHistory{shard: 0, registrationSettledHead: func() (uint64, []byte) { return selectedNonce, selected }}}
		// Labelled synthetic selected-root source; the original registry
		// decoder is independently exercised against committed native writer
		// roots in TestQualSP222RegistryPendingSettlementAndPaidRedrive.
		require.NoError(t, e.BindRegistryOriginRetention(func(got []byte) (map[string]struct{}, error) {
			readers++
			require.Equal(t, root, got)
			if !available {
				return nil, vm.ErrDRWAExecution
			}
			if !confirmed {
				return map[string]struct{}{}, nil
			}
			return map[string]struct{}{string(hash): {}}, nil
		}))
		return e, service
	}
	e, service := open(true)
	proof := encode(&block.HeaderProof{HeaderHash: hash, HeaderNonce: 13, HeaderRound: 19, HeaderEpoch: 3})
	result := encode(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: 13, HeaderRound: 19, HeaderEpoch: 3}})
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, registry, hash, encode(registry), nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ProofsUnit, registry, hash, proof, nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, registry, hash, result, nil, nil))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, other, encode(ordinary), nil, nil))
	pre, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	selected = other
	require.ErrorIs(t, e.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	got, err := e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	require.Zero(t, readers)
	selected = frontierHash
	available = false
	require.ErrorIs(t, e.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	got, err = e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	available = true
	// Native settlement can lag execution. A root that does not yet cover
	// these origins cannot convert a window reference to a class reference
	// or release it. This is a labelled synthetic settled-header supplier.
	lagged := &block.HeaderV3{Nonce: 149, Round: 150, Epoch: 4, TimestampMs: frontier.TimestampMs,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 12, HeaderHash: hasher.Compute("labelled earlier result"), RootHash: root}}}
	laggedHash := hasher.Compute(string(encode(lagged)))
	selected, selectedNonce, confirmed = laggedHash, lagged.Nonce, false
	require.NoError(t, e.AdvanceNativeWindow(lagged, laggedHash))
	got, err = e.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, pre, got)
	selected, selectedNonce, confirmed = frontierHash, frontier.Nonce, true
	require.NoError(t, e.AdvanceNativeWindow(frontier, frontierHash))
	// A native writer arriving beyond the rolling boundary is classified
	// against the same settled root, not treated as a positive window read.
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.ProofsUnit, registry, hash, proof, frontier, frontierHash))
	require.NoError(t, e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, ordinary, other, encode(ordinary), frontier, frontierHash))
	_, err = qualReadNativeWindowRecord(t, e, dataRetriever.BlockHeaderUnit, registry, hash, frontier, frontierHash)
	require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
	require.NoError(t, service.CloseAll())
	e, service = open(false)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	for _, item := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{dataRetriever.BlockHeaderUnit, encode(registry)}, {dataRetriever.ProofsUnit, proof}, {dataRetriever.ExecutionResultsUnit, result}} {
		raw, err := e.retention.read(item.unit, 3, hash)
		require.NoError(t, err)
		require.Equal(t, item.raw, raw)
		i, found := e.retention.position(item.unit, hash)
		require.True(t, found)
		require.Equal(t, [][]byte{e.registryConsumer(hash)}, e.retention.entries[i].Consumers)
	}
	gotHeader, err := e.Header(0, hash)
	require.NoError(t, err)
	require.Equal(t, encode(registry), encode(gotHeader))
	gotProof, err := e.Proof(0, hash)
	require.NoError(t, err)
	require.Equal(t, proof, encode(gotProof))
	gotResult, err := e.ExecutionResult(hash, 3)
	require.NoError(t, err)
	require.Equal(t, result, gotResult)
	_, err = e.retention.read(dataRetriever.BlockHeaderUnit, 3, other)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Len(t, e.retention.entries, 3)
}

package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// This is an ordinary storage fixture, not a registry admission or a
// production consumer selection. It checks the existing independent-reference
// storage contract across a cold reopen after the rolling window has closed.
func TestQualFresh19SP222IndependentReferenceSurvivesWindowColdReopen(t *testing.T) {
	const validity = uint64(596000) // selected synthetic Q2, same as the window tests.
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	dir := t.TempDir()
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	h := &block.HeaderV3{ShardID: 0, Nonce: 13, Round: 19, Epoch: 3, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw := encode(h)
	hash := hasher.Compute(string(raw))
	proof := &block.HeaderProof{HeaderHash: hash, HeaderShardId: 0, HeaderEpoch: 3, HeaderNonce: 13, HeaderRound: 19}
	res := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderEpoch: 3, HeaderNonce: 13, HeaderRound: 19, GasUsed: 13}, AccumulatedFees: big.NewInt(31), DeveloperFees: big.NewInt(3)}
	proofRaw, resultRaw := encode(proof), encode(res)
	records := []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{
		{dataRetriever.BlockHeaderUnit, raw},
		{dataRetriever.ProofsUnit, proofRaw},
		{dataRetriever.ExecutionResultsUnit, resultRaw},
	}
	independent := hasher.Compute("test-only independent ordinary storage consumer")
	open := func(fresh bool) (*drwaFinalityEvidence, *dataRetriever.ChainStorer) {
		t.Helper()
		service := dataRetriever.NewChainStorer()
		pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), fresh)
		require.NoError(t, err)
		return &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: qualWindowTimeFlags()}, service
	}
	src, service := open(true)
	t.Cleanup(func() {
		if service != nil {
			require.NoError(t, service.CloseAll())
		}
	})
	for _, r := range records {
		require.NoError(t, src.PinNativeWindowRecord(r.unit, h, hash, r.raw, nil, nil))
		require.NoError(t, src.RetainNativeRecord(r.unit, h.GetShardID(), h.GetEpoch(), hash, r.raw, independent))
	}
	frontier := &block.HeaderV3{ShardID: 0, Nonce: 150, Round: 151, Epoch: 4, TimestampMs: h.TimestampMs + validity + 1, LastExecutionResult: &block.ExecutionResultInfo{}}
	require.NoError(t, src.AdvanceNativeWindow(frontier, hasher.Compute(string(encode(frontier)))))
	require.NoError(t, service.CloseAll())
	service = nil
	// No native fallback storer is installed after this reopen.
	src, service = open(false)
	gotHeader, err := src.Header(h.GetShardID(), hash)
	require.NoError(t, err)
	require.Equal(t, raw, encode(gotHeader))
	gotProof, err := src.Proof(h.GetShardID(), hash)
	require.NoError(t, err)
	require.Equal(t, proofRaw, encode(gotProof))
	gotResult, err := src.ExecutionResult(hash, h.GetEpoch())
	require.NoError(t, err)
	require.Equal(t, resultRaw, gotResult)
	require.Len(t, src.retention.entries, len(records))
	for _, entry := range src.retention.entries {
		require.Equal(t, [][]byte{independent}, entry.Consumers)
	}
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary result and header metadata in the existing in-process
// native source fixture. This is a retrieval test: no finality, protected
// account item, transaction authorization or settlement is established.
func TestDep2Round29RecipientCarrierSelectsExactOrdinaryResult(t *testing.T) {
	n := newSP222Node(t, 0, true)
	root, journal := qualSP224State(t, n.store)
	const producer uint32 = 1
	makeHeader := func(shard uint32, nonce uint64, results ...*block.ExecutionResult) *block.HeaderV3 {
		return &block.HeaderV3{ShardID: shard, Nonce: nonce, Round: 20 + nonce, Epoch: 3,
			ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}, ExecutionResults: results}
	}
	original := makeHeader(producer, 10)
	origin := n.hold(original)
	other := makeHeader(producer, 11)
	otherHash := n.hold(other)
	result := func(h *block.HeaderV3, hash []byte) *block.ExecutionResult {
		return &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bytes.Clone(hash), HeaderNonce: h.Nonce, HeaderRound: h.Round,
			HeaderEpoch: h.Epoch, RootHash: bytes.Clone(root),
		}}
	}
	unrelated := makeHeader(producer, 12, result(other, otherHash))
	carrying := makeHeader(producer, 13, result(original, origin))
	ignored := makeHeader(2, 13)
	second := makeHeader(producer, 14, result(original, origin))
	makeProposal := func(h *block.HeaderV3) block.ShardDataProposal {
		return block.ShardDataProposal{ShardID: h.ShardID, HeaderHash: n.hold(h),
			Nonce: h.Nonce, Round: h.Round, Epoch: h.Epoch}
	}
	pIgnored, pUnrelated, pCarrying, pSecond := makeProposal(ignored), makeProposal(unrelated), makeProposal(carrying), makeProposal(second)
	// Independently calculate the budget charged for each actual
	// marshalled header and its test-supplied retrieval proof.
	charge := func(p block.ShardDataProposal) int {
		t.Helper()
		raw, err := n.mar.Marshal(n.src.headers[string(p.HeaderHash)])
		require.NoError(t, err)
		proof, err := n.mar.Marshal(n.src.proofs[string(p.HeaderHash)])
		require.NoError(t, err)
		return len(p.HeaderHash) + len(raw) + len(proof)
	}
	for _, tc := range []struct {
		name      string
		proposals []block.ShardDataProposal
		queried   []block.ShardDataProposal
		found     bool
	}{
		{"other shard ignored and unrelated result skipped", []block.ShardDataProposal{pIgnored, pUnrelated, pCarrying}, []block.ShardDataProposal{pUnrelated, pCarrying}, true},
		{"no matching result", []block.ShardDataProposal{pIgnored, pUnrelated}, []block.ShardDataProposal{pUnrelated}, false},
		{"duplicate carrying result is ambiguous", []block.ShardDataProposal{pCarrying, pSecond}, []block.ShardDataProposal{pCarrying, pSecond}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const capBytes = 65536
			remaining := capBytes
			n.src.asked = nil
			got, err := n.imp.recipientSourceCarrier(&block.MetaBlockV3{ShardInfoProposal: tc.proposals}, producer, origin, &remaining)
			if tc.found {
				require.NoError(t, err)
				require.Equal(t, pCarrying.HeaderHash, got.hash)
				require.Equal(t, carrying, got.header)
				raw, e := n.mar.Marshal(carrying)
				require.NoError(t, e)
				require.Equal(t, raw, got.raw)
			} else {
				require.ErrorIs(t, err, ErrFinalityImport)
				require.Nil(t, got)
			}
			expected := capBytes
			var reads []string
			for _, p := range tc.queried {
				expected -= charge(p)
				reads = append(reads, "h:"+string(p.HeaderHash), "p:"+string(p.HeaderHash))
			}
			require.Equal(t, expected, remaining)
			require.Equal(t, reads, n.src.asked)
			after, j := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, j)
		})
	}
}

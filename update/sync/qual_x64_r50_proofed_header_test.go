package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/update"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50ProofedHeaderWalkRequiresExactTarget(t *testing.T) {
	var calls int
	p := &pendingEpochStartShardHeader{targetEpoch: 7, expectedNonce: 12, candidates: map[string]data.HeaderHandler{"old": &block.Header{}},
		onProofedHeader: func(data.HeaderHandler, []byte) { calls++ }}
	for _, h := range []*block.Header{{Nonce: 11, Epoch: 7}, {Nonce: 12, Epoch: 8}} {
		done, err := p.processProofedHeader(proofedHeaderInfo{header: h})
		require.False(t, done)
		if h.GetNonce() == 12 {
			require.ErrorIs(t, err, update.ErrEpochStartShardHeaderNotFound)
		} else {
			require.NoError(t, err)
		}
	}
	require.Zero(t, calls)
	require.EqualValues(t, 12, p.expectedNonce)
	require.Contains(t, p.candidates, "old")

	done, err := p.processProofedHeader(proofedHeaderInfo{header: &block.Header{Nonce: 12, Epoch: 6}})
	require.NoError(t, err)
	require.False(t, done)
	require.Equal(t, 1, calls, "a proofed predecessor must be observed")
	require.EqualValues(t, 13, p.expectedNonce)
	require.Empty(t, p.candidates)
}

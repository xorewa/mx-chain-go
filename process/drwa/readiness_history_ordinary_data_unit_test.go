package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// This is a pure data-projection test. The bytes are inert and establish
// neither native history, ACK authenticity, readiness nor a funded operation.
func TestOrdinaryReadinessHistoryLegProjection(t *testing.T) {
	for _, shards := range []uint32{1, 2, 7, 9, 255} {
		const width = 32
		targets := make([]byte, 0, 4*int(shards))
		commitments := make([]byte, width*int(shards))
		outcomes := make([]byte, 32)
		for shard := uint32(0); shard < shards; shard++ {
			targets = binary.BigEndian.AppendUint32(targets, shard)
			commitments[int(shard)*width] = byte(shard + 1)
			outcomes[shard/8] |= 1 << (shard % 8)
		}
		funding := &CarrierFundingState{Legs: shards, Phase: CarrierTerminal, Outcomes: outcomes}
		require.NoError(t, verifyReadinessHistoryLegs(targets, commitments, width, shards, funding))
	}
}

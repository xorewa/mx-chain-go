package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// LATCH finding 3. Every R1 signing-set lookup (verifyR1Proof ->
// RequireDRWASigningSet(p.HeaderEpoch, ...)) is for a proof bound to its
// header (decodeProof requires p.HeaderEpoch == header epoch; pinned by
// TestCanonicalResultReader_Rejection) whose header passed r1ValidProofEpoch
// against the executing block B: only B's epoch and the one before. Those are
// exactly the two epochs the coordinator checks when B's epoch starts
// (EpochStartAction), after a restart (loadState: current and previous) and
// for every replayed B (LoadDRWAStateForReplay / InstallDRWABootstrapReplaySets:
// [oldest, selected]). An older retained epoch is never looked up.
func TestQualLatchR1LookupDomainIsTheExecutingEpochAndThePrevious(t *testing.T) {
	b := &block.MetaBlockV3{Epoch: 5}
	for epoch, allowed := range map[uint32]bool{5: true, 4: true, 3: false, 2: false, 0: false, 6: false} {
		require.Equal(t, allowed, r1ValidProofEpoch(b, &block.MetaBlockV3{Epoch: epoch}), "epoch %d", epoch)
	}
	require.False(t, r1ValidProofEpoch(b, &block.MetaBlock{Epoch: 5, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{}}}}),
		"an epoch-start header is never R1 evidence")
	require.True(t, r1ValidProofEpoch(&block.MetaBlockV3{Epoch: 0}, &block.MetaBlockV3{Epoch: 0}))
}

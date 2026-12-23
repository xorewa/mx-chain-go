package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C20 (independent test-validity check, TEST ONLY, scratch worktree).
// C17's duplicate case plants two version-2 observations; the field
// comparison at holderNativeClassProof.go:374-377 refuses them even with the
// duplicate guard (190-192) removed. Here the planted observation is the
// committed head's own (version, commitment, origin): one copy alone is
// accepted, so the refusal of two copies can come only from the duplicate
// guard. (A promotion block cannot test this guard through canonical:
// currentHolderLineage -> matchedPromotion already requires exactly one.)
//
// The length check at holderNativeClassProof.go:370-372 is covered (by the
// C17 short-field cases) but not pinned: on every path `expected` is either a
// head whose field lengths were already checked (current 361, retained
// 313, lineage 37-38) or
// a planted observation that the field comparison at 374-377 also refuses.
// It is defence in depth: with it removed, every Holder test in this
// package still passes (C20 mutant M2).
func TestC20R3HolderCanonicalRefusesDuplicatedHeadIdenticalObservation(t *testing.T) {
	c, view, ctx := c17CommittedHolderDecision(t)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	head, raw, err := owner.canonical(ctx, view.Key)
	require.NoError(t, err, "control: the unchanged head is canonical")
	log := c17FinalHeadLog(view.Key, head.version, head.commitment, head.origin)
	root, journal := qualSP224State(t, c.n.store)

	c17HolderObservations(c, log)
	one, oneRaw, err := owner.canonical(ctx, view.Key)
	c17HolderObservations(c)
	require.NoError(t, err, "control: one observation equal to the head is accepted")
	require.Equal(t, head.commitment, one.commitment)
	require.Equal(t, raw, oneRaw)

	c17HolderObservations(c, log, log)
	got, gotRaw, err := owner.canonical(ctx, view.Key)
	c17HolderObservations(c)
	require.Same(t, ErrHolderDecisionAdmission, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Empty(t, gotRaw)
	require.Empty(t, got.commitment)

	_, _, err = owner.canonical(ctx, view.Key)
	require.NoError(t, err)
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

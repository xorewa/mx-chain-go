package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// FINAL_REVIEW N-2, lane I item 3 (sub-lane A, rule W): the selected-meta
// replay (factory drwaSelectedMeta{Replay,Resume,Context,Checkpoint}.go)
// classes every return at its source, and the shard INITIAL plane
// propagates that class (keepNodeLocalFault) instead of wrapping the whole
// replay as node-local. The source below returns exactly the error shapes
// the factory replay produces (factory laneISelectedMetaReplayClasses, run by
// TestC2JCanonicalInitialPredecessor).
type claudeN2UnavailableSelectedSource struct {
	*initialShardProfileHoldSource
	replayErr error
	calls     int
}

func (s *claudeN2UnavailableSelectedSource) NativeSelectedMetaPredecessor(NativeInitialPlaneBinding) ([]byte, error) {
	s.calls++
	return nil, s.replayErr
}

var errLaneIReplayStore = errors.New("SYNTHETIC: this node's nonce index is unavailable")

func TestQualClaudeN2SelectedHistoryFailureIsNodeLocalOnThePlane(t *testing.T) {
	for _, tc := range []struct {
		name   string
		replay error
		class  vm.DRWAErrorClass
	}{
		// This node's store (selectedMetaLocalRecord in the factory).
		{"replay store fault", vm.DRWALocalRecordFault("selected-meta nonce index read", ErrFinalityImport, errLaneIReplayStore), vm.DRWANodeLocal},
		// This node's per-node read budget (nativeReadBytes).
		{"replay per-node budget", vm.DRWAConfigFault("selected-meta replay read budget", ErrFinalityImport), vm.DRWANodeLocal},
		// A refusal of hash-authenticated committed content.
		{"replay content refusal", ErrFinalityImport, vm.DRWADeterministic},
		// The progress stop of this node's resumable replay.
		{"replay progress stop", NativeWorkPending(ErrInitialHistoryIncomplete), vm.DRWAPending},
		// A cause the replay did not class stays node-local (default rule).
		{"replay unclassified cause", errLaneIReplayStore, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newInitialShardHistoryFixture(t, true)
			source := &claudeN2UnavailableSelectedSource{replayErr: tc.replay,
				initialShardProfileHoldSource: &initialShardProfileHoldSource{
					initialShardHistoryFixtureSource: x.source, localBinding: x.binding.clone(),
					previous: x.f.args.Hasher.Compute("selected predecessor")}}
			x.f.args.Source = source
			holder := HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
				Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
				PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}

			// The holder-decision plane check (holderNativeCurrentControl.go
			// VerifyNativeHolderAppliedPlane) and C01 reach this predicate.
			err := x.f.VerifyNativeShardInitialPlane(x.ctx, holder)
			require.Equal(t, 1, source.calls)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			// The holder decision's transaction outcome mapping.
			outcome := holderDecisionOutcome(err)
			switch tc.class {
			case vm.DRWANodeLocal:
				require.ErrorIs(t, err, vm.ErrDRWAExecution, "the block fails and the node stops")
				require.ErrorIs(t, err, tc.replay, "the cause is kept")
				require.True(t, vm.IsDRWAHookFailure(err))
				require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
				require.ErrorIs(t, outcome, vm.ErrDRWAExecution, "never a public refusal")
			case vm.DRWADeterministic:
				require.Equal(t, ErrFinalityImport, err, "the public refusal, identical on every node")
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
				require.False(t, vm.IsDRWAHookFailure(err))
				require.NotErrorIs(t, outcome, vm.ErrDRWAExecution)
				require.ErrorIs(t, outcome, ErrFinalityImport)
			case vm.DRWAPending:
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending, "block-failing, retried, never latched")
				require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
				require.True(t, vm.IsDRWAHookFailure(err))
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(outcome))
			}

			// The active-profile reader (D01 enrollment, the active-profile
			// commitment, the supply resources, terminal D2, P1 bounds) keeps
			// the class through readNativeInitialMinimum.
			read := x.f.NativeInitialActiveProfileReader(source)
			require.NotNil(t, read)
			digest, err := read(x.ctx)
			require.Zero(t, digest)
			require.Equal(t, 2, source.calls)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			if tc.class == vm.DRWADeterministic {
				require.Equal(t, ErrFinalityImport, err)
			}
		})
	}
}

// Error classes step 2: keepNodeLocal is retired; every flattening site
// uses keepNodeLocalFault, which keeps every node-local class (keepNodeLocal
// kept only vm.ErrDRWAExecution and dropped an unavailable validator set and
// a missing trie node). Lane I item 3: nativeHistoryNodeLocal is retired;
// the plane's replay site is keepNodeLocalFault(selectedErr, ErrFinalityImport).
func TestQualClaudeN2FlatteningSitesKeepTheNodeLocalClass(t *testing.T) {
	require.Equal(t, ErrFinalityImport, keepNodeLocalFault(nil, ErrFinalityImport))
	wrapped := vm.DRWALocalRecordFault("selected-meta replay", ErrFinalityImport)
	require.ErrorIs(t, wrapped, vm.ErrDRWAExecution)
	require.ErrorIs(t, wrapped, ErrFinalityImport)
	require.Same(t, wrapped, keepNodeLocalFault(wrapped, ErrFinalityImport), "an already node-local fault is not wrapped twice")
	require.Same(t, wrapped, keepNodeLocalFault(wrapped, errDirectHolderRoute))
	require.Equal(t, errDirectHolderRoute, keepNodeLocalFault(ErrFinalityImport, errDirectHolderRoute),
		"a content refusal keeps the caller's own public class")
	for name, cause := range claudeS1NodeLocalCauses() {
		got := keepNodeLocalFault(cause, errDirectHolderRoute)
		require.ErrorIs(t, got, vm.ErrDRWAExecution, name)
		require.ErrorIs(t, got, cause, name)
	}
}

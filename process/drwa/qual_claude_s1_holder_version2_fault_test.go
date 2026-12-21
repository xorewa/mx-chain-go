package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// N-1 red -> green on the real native owner, sole writer and native tx
// processor. A version-2 decision whose predecessor read (the retained
// association data of the FINAL version 1, holderCurrentLineage through
// holderNativeRegistry StageOwnedNativeDecision) fails with this node's
// local history unavailable ends as vm.ErrDRWAExecution: the node stops; it
// is not the public refusal (an ordinary failed transaction) that would let
// this node diverge from nodes that can serve the read. Red on e53480990fd:
// ErrHolderDecisionAdmission mapped to the public refusal.
func TestQualClaudeS1HolderVersion2PredecessorReadFaultStopsTheNode(t *testing.T) {
	// R1 revision 3 and amendment 1: the predecessor read is committed
	// current state (the selected prior root), not retained history. A
	// pruned retained history is therefore no longer read and the decision
	// applies; a missing trie node of the current root is this node's own
	// storage and still stops the node, never the public refusal.
	for _, tc := range []struct {
		name    string
		history error
		current bool
	}{
		{"local history pruned is not read", fmt.Errorf("%w: retained native history pruned", ErrFinalityImport), false},
		{"current root trie node missing", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newClaudeHolderOriginalWorld(t)
			first, view, _, b, ctx := o.firstFinal(HolderEligibilityDecision)
			req, _, ctx := o.successor(first, view, b, ctx)
			defer o.clock.End(ctx)
			o.consumer.finish = func(_ *vmcommon.VMOutput, complete func() error) error { return complete() }
			o.success.readErr = tc.history
			if tc.current {
				spy := &claudeR1RootSpy{AccountsAdapter: o.n.imp.holderPrior.codec.state.accounts, fail: o.history.root}
				o.n.imp.holderPrior.codec.state.accounts = spy
				defer func() { o.n.imp.holderPrior.codec.state.accounts = spy.AccountsAdapter }()
			}
			root, journal := qualSP224State(t, o.n.store)
			rc, err := o.process(o.transaction(req, 0))
			if !tc.current {
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, rc, "the decision applies without retained history")
				return
			}
			require.NotEqual(t, vmcommon.Ok, rc)
			require.ErrorIs(t, err, vm.ErrDRWAExecution, "a local read fault stops the node (err=%v)", err)
			require.False(t, errors.Is(err, vm.ErrDRWADirectHolderRefused), "never the public refusal (err=%v)", err)
			require.Nil(t, o.consumer.output)
			after, at := qualSP224State(t, o.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}
}

// Control: the same version-2 decision with the predecessor read served and
// a version that does not follow the FINAL head (version 3 over version 1)
// is the transaction's own content: the public refusal, never
// vm.ErrDRWAExecution, and nothing is written.
func TestQualClaudeS1HolderVersionMismatchWithAServedReadIsAPublicRefusal(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	first, view, _, b, ctx := o.firstFinal(HolderEligibilityDecision)
	req, _, ctx := o.successor(first, view, b, ctx)
	defer o.clock.End(ctx)
	// The body claims version 3; the FINAL head is version 1, served by the
	// read. holderNativeRegistry StageOwnedNativeDecision refuses the version
	// before any authority check (the version-2 certificate is kept).
	req.Version = 3
	req.Body = claudeHolderDecisionBody(t, o.codec, req, 0, 0, 8000)
	o.consumer.finish = func(_ *vmcommon.VMOutput, complete func() error) error { return complete() }
	root, journal := qualSP224State(t, o.n.store)
	rc, err := o.process(o.transaction(req, 0))
	require.NotEqual(t, vmcommon.Ok, rc)
	require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused, "the public refusal (err=%v)", err)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution), "content, not a node fault (err=%v)", err)
	require.Nil(t, o.consumer.output)
	after, at := qualSP224State(t, o.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

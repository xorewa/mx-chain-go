package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane I2 (BLAST_RADIUS g2 follow-up): the holder decisions of one executing
// block share the importer's bounded origin workset (FinalityImport.maxItems,
// from the startup record's RecordBytes). Every node executes the same block
// and counts the same items, so a decision that finds no room is refused
// deterministically: an ordinary failed transaction, as for any other
// content refusal. Before the fix the reservation returned a raw
// ErrFinalityImport that holderDecisionOutcome passed through and processorV2
// (drwaHolderDecisionOriginal.go) joined with vm.ErrDRWAExecution: every
// node failed the block on every retry once a block carried more decisions
// than the workset holds.
func TestQualLaneI2HolderDecisionOverTheBlockWorksetIsAnOrdinaryRefusal(t *testing.T) {
	for _, room := range []int{0, 1} {
		o := newClaudeHolderOriginalWorld(t)
		req, _, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
		items, err := o.n.imp.records.originItems(o.n.imp.executing)
		require.NoError(t, err)
		// A first profile needs two slots; leave fewer.
		o.n.imp.maxItems = len(items) + room
		o.consumer.finish = func(*vmcommon.VMOutput, func() error) error {
			t.Fatal("a decision without workset room must not reach its terminal")
			return nil
		}
		root, journal := qualSP224State(t, o.n.store)
		rc, err := o.process(o.transaction(req, 0))
		o.clock.End(ctx)
		require.Error(t, err)
		require.NotEqual(t, vmcommon.Ok, rc)
		require.Nil(t, o.consumer.output)
		got := o.consumer.lastErr
		require.ErrorIs(t, got, vm.ErrDRWADirectHolderRefused, "the public refusal (room %d): %v", room, got)
		require.ErrorIs(t, got, ErrFinalityImport, "the cause is kept")
		require.False(t, errors.Is(got, vm.ErrDRWAExecution), "never the block-failing class: %v", got)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
		after, at := qualSP224State(t, o.n.store)
		require.Equal(t, root, after, "the native journal rolls back")
		require.Equal(t, journal, at)
	}
}

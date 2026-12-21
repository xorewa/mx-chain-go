package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// ErrDRWAExecution sweep S1 / BLOCKABORT H4 (4cf66148b6a, branch BLOCKABORT
// unit at holderNativeDecisionOriginal.go "e != nil && !completed &&
// ErrDRWADirectHolderRefused"): the real owner stages an admitted decision
// through the sole writer, then the V2 terminal refuses it publicly before the
// private completion - the refusal processorV2 finishNativeHolderDecisionOriginal
// returns for a gas limit above the accepted factor. The owner must return
// that public refusal (an ordinary failed transaction for the V2 executor),
// never joined with vm.ErrDRWAExecution, and the original journal is rolled
// back: no pending decision, no root or journal change.
func TestQualClaudeS1HolderTerminalPublicRefusalIsNotADRWAExecutionFault(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	req, view, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
	defer o.clock.End(ctx)
	terminals := 0
	o.consumer.finish = func(*vmcommon.VMOutput, func() error) error {
		terminals++
		return vm.NewDRWAPublicError("DRWA native operation refused",
			fmt.Errorf("%w: gas provided exceeds the accepted factor", vm.ErrDRWADirectHolderRefused))
	}
	root, journal := qualSP224State(t, o.n.store)
	rc, err := o.process(o.transaction(req, 0))
	require.Equal(t, 1, terminals)
	require.NotEqual(t, vmcommon.Ok, rc)
	require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution), "a public terminal refusal is not a DRWA execution fault (err=%v)", err)
	require.Nil(t, o.consumer.output)
	after, at := qualSP224State(t, o.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	raw, e := o.n.imp.records.key("pending", view.Key)
	require.NoError(t, e)
	pending, e := o.n.imp.records.read(raw)
	require.NoError(t, e)
	require.Empty(t, pending, "no decision is staged")
}

package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The refusals of three functions of the setup half that no operation's own
// path reaches with the inputs the operations give them, asked directly at
// the functions' own bounds: the transition to come of a phase that is none
// or of a token the frame cannot carry; a redrive into an output that cannot
// take another call; and what an advance retains, for a phase already
// complete, for a token the frame cannot carry.
func TestQualSP238STransitionToComeRedriveAndRetainedAtTheirBounds(t *testing.T) {
	o := sp238SOpsNew(t)
	w, token := o.m, o.i.token
	long := bytes.Repeat([]byte{1}, 1<<20)

	// transitionToCome.
	sealed, err := w.origin.transitionToCome(token, 1, w.ceb.hash, "SETUP_SEALED")
	require.NoError(t, err)
	require.Equal(t, token, sealed.token)
	_, err = w.origin.transitionToCome(token, 1, w.ceb.hash, "NOT_A_PHASE")
	require.ErrorIs(t, err, ErrSetupOrigin, "a phase the setup family does not have")
	_, err = w.origin.transitionToCome(long, 1, w.ceb.hash, "SETUP_SEALED")
	require.Error(t, err, "a token the frame cannot carry")

	// Redrive into an output that cannot take another call: refused before
	// the funding is asked, nothing written.
	w.open("SETUP_READY_ACK")
	o.commit()
	for label, output := range map[string]*vmcommon.VMOutput{
		"an output with an account that is none": {OutputAccounts: map[string]*vmcommon.OutputAccount{"a": nil}},
		"an output whose transfer index cannot advance": {OutputAccounts: map[string]*vmcommon.OutputAccount{
			"a": {OutputTransfers: []vmcommon.OutputTransfer{{Index: ^uint32(0)}}}}},
	} {
		w.refused(label, func() error {
			_, e := w.origin.Redrive(output, token, "SETUP_READY_ACK", 0, 1000)
			require.ErrorIs(t, e, ErrSetupOrigin, label)
			return e
		})
	}
	// The control: the same redrive into an empty output emits the call.
	out := &vmcommon.VMOutput{}
	_, err = w.origin.Redrive(out, token, "SETUP_READY_ACK", 0, 1000)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(out), 1)

	// retainedBy: a phase that is already complete leaves no completion
	// receipt to retain; one that is not leaves one.
	binding := sp238SReady(t, w.ceb)
	evidence := []setupPhaseEvidence{{binding: binding, commitment: sp226Hash([]byte("commitment"))}}
	pending, effect, err := o.ops.retainedBy(w.records, token, 1, w.ceb.hash, "OPEN", evidence, []bool{false})
	require.NoError(t, err)
	complete, same, err := o.ops.retainedBy(w.records, token, 1, w.ceb.hash, "OPEN", evidence, []bool{true})
	require.NoError(t, err)
	require.Equal(t, effect, same)
	require.Len(t, complete, len(pending)-1, "no completion receipt for a phase that is complete")
	require.Equal(t, pending[len(pending)-1], complete[len(complete)-1], "the funding's write is the last of both")
	// A token the frame cannot carry: for the seal, the phase to come cannot
	// be named; for the open, the seal's effect cannot be.
	_, _, err = o.ops.retainedBy(w.records, long, 1, w.ceb.hash, "SETUP_SEALED", nil, nil)
	require.Error(t, err, "the seal of a token the frame cannot carry")
	_, _, err = o.ops.retainedBy(w.records, long, 1, w.ceb.hash, "OPEN", nil, nil)
	require.Error(t, err, "the open of a token the frame cannot carry")
}

package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
)

// sp238ActivationState is every record an activation writes or leaves, as the
// store holds it now.
func sp238ActivationState(e *sp238Entry) map[string][]byte {
	ctx := e.r.ctx
	epoch := qualA38U64(1)
	subject := qualRecordFrame([]byte{1}, e.token)
	return map[string][]byte{
		"activation":  e.value(append([]byte(registrationActivationPrefix), e.token...)),
		"genesis CEB": e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...)),
		"pointer":     e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)),
		"lifecycle":   e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)),
		"counter A":   e.value(append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte("TEST_TOKEN_CLASS_A"))...)),
		"counter B":   e.value(append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte("TEST_TOKEN_CLASS_B"))...)),
		"phase":       e.value(e.phaseKey),
		"intent":      e.value(append([]byte(registrationIntentPrefix), ctx.intentID...)),
		"association": e.value(append([]byte(registrationAssociationPrefix), e.token...)),
	}
}

// K.13 K35: after a reopen across the activation boundary the node holds
// either the complete activation or the prior registered state, never a part
// of one. Lane H's activation entry world, through the real processor; the
// reopen is the store recreated at a committed root.
func TestQualSP238ReopenAcrossTheActivationBoundary(t *testing.T) {
	reopen := func(e *sp238Entry, root []byte) {
		require.NoError(t, e.r.w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		reopened, err := e.r.w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, reopened, "the whole state, by its root")
	}
	registeredOnly := func(label string, state map[string][]byte, e *sp238Entry) {
		require.Equal(t, qualRecordFrame(e.token, e.r.ctx.intentID, []byte("BootstrapDeny")), state["activation"], label)
		for _, name := range []string{"genesis CEB", "pointer", "lifecycle", "counter A", "counter B"} {
			require.Empty(t, state[name], "%s: %s", label, name)
		}
		require.Equal(t, "PENDING", string(qualA38Split(state["phase"])[1]), label)
		require.NotEmpty(t, state["intent"], label)
		require.NotEmpty(t, state["association"], label)
	}
	complete := func(label string, state map[string][]byte, e *sp238Entry) {
		require.Equal(t, "Active", string(qualA38Split(state["activation"])[2]), label)
		for _, name := range []string{"genesis CEB", "pointer", "lifecycle", "counter A", "counter B"} {
			require.NotEmpty(t, state[name], "%s: %s", label, name)
		}
		require.Equal(t, "COMPLETE", string(qualA38Split(state["phase"])[1]), label)
	}

	// A committed activation: after the reopen it is complete, exactly as
	// committed, and the same original again activates nothing more.
	e := sp238EntryNew(t, &sp238Entry{})
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	committed := sp238ActivationState(e)
	complete("committed", committed, e)
	root, err := e.r.w.store.Commit()
	require.NoError(t, err)
	reopen(e, root)
	require.Equal(t, committed, sp238ActivationState(e), "the complete activation after the reopen")
	again, againErr := e.r.run()
	t.Logf("SP2-38_REOPEN the same activation after the reopen: code=%s err=%v", again, againErr)
	// An ordinary denial: a user error and no processing error.
	require.NoError(t, againErr)
	require.Equal(t, vmcommon.UserError, again)
	require.Equal(t, committed, sp238ActivationState(e), "nothing more is written")

	// An activation that ran and was not committed (the node stopped before
	// its block was): the reopen at the last committed root gives the prior
	// registered state, whole, and the activation can then take place.
	e = sp238EntryNew(t, &sp238Entry{})
	prior, err := e.r.w.store.Commit()
	require.NoError(t, err)
	before := sp238ActivationState(e)
	registeredOnly("before", before, e)
	code, err = e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	complete("ran, not committed", sp238ActivationState(e), e)
	reopen(e, prior)
	require.Equal(t, before, sp238ActivationState(e), "the prior registered state after the reopen")
	code, err = e.r.run()
	t.Logf("SP2-38_REOPEN the activation after the reopen at the prior root: code=%s err=%v", code, err)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	complete("after the reopen", sp238ActivationState(e), e)

	// A refused activation, committed with its block and reopened: the
	// registered state, nothing of an activation.
	e = sp238EntryNew(t, &sp238Entry{frame: func(_ *sp238Entry, good []byte) []byte { return good[:len(good)-1] }})
	before = sp238ActivationState(e)
	e.refused("a truncated certificate frame")
	root, err = e.r.w.store.Commit()
	require.NoError(t, err)
	reopen(e, root)
	after := sp238ActivationState(e)
	require.Equal(t, before, after, "the registered state after a refused activation and a reopen")
	registeredOnly("refused", after, e)
}

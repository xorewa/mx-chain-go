package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// Observation O-3 of the SP2-23 audit: scheduled execution calls the
// transaction processor's plain entry (ProcessTransaction), which opens no
// lease context. A valid lease-bound original — here a complete activation of
// a registered token, which succeeds through the lease entry — is, through
// the plain entry of upstream's metachain transaction processor, a plain
// denial: a user error and no processor error (not the fatal class), the
// operation does not take place and the state root is the one before. The
// same original through the lease entry then activates the token (control).
func TestQualSP223LeaseBoundOriginalThroughThePlainEntryIsAPlainDenial(t *testing.T) {
	activation := func(e *sp238Entry) []byte {
		return e.value(append([]byte(registrationActivationPrefix), e.token...))
	}

	e := sp238EntryNew(t, &sp238Entry{})
	w := e.r.w
	meta := lanetMetaOf(t, w)
	meta.checkEpoch()
	root, _ := qualSP224State(t, w.store)
	before := activation(e)
	require.Equal(t, "BootstrapDeny", string(qualA38Split(before)[2]))

	code, err := meta.processor.ProcessTransaction(w.tx)
	require.NoError(t, err)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, before, activation(e), "the token is not activated without the lease")
	require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), "no lifecycle record")
	after, _ := qualSP224State(t, w.store)
	require.Equal(t, root, after, "the state root is unchanged")

	// Control: the same kind of original through the lease entry.
	control := sp238EntryNew(t, &sp238Entry{})
	run := lanetMetaRun(t, "activation through the lease entry", control.r.w)
	require.NoError(t, run.err)
	require.Equal(t, vmcommon.Ok.String(), run.Code)
	require.Equal(t, "Active", string(qualA38Split(activation(control))[2]))
}

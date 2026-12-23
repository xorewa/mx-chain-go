package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY11RegistrationHeldApplicationAccountDecodeCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	before, err := w.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, c.verifyApplicationRoot(w.ref, w.settled, w.records))
	cause := errors.New("test-only held account decoder unavailable")
	fault := vm.DRWALocalRecordFault("held account decoder", cause)
	original := c.owner.args.Marshaller
	decoder := &r22AccountDecodeUnavailable{Marshalizer: original, failAt: 1, failure: fault}
	c.owner.args.Marshaller = decoder
	defer func() { c.owner.args.Marshaller = original }()
	err = c.verifyApplicationRoot(w.ref, w.settled, w.records)
	require.Equal(t, 1, decoder.calls)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
}

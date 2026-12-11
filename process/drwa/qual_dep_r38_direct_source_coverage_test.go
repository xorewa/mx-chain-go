package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A failed read-only position lookup admits no route. If the native store
// also reports that rollback is unavailable, the original owner must
// preserve both errors and return no execution output. This specimen never
// reaches a source reservation or debit; no missing supplier is simulated.
func TestQualDepR38DirectSourceReadRefusalWithUnavailableRollback(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	_, identity := w.identity(t)
	require.True(t, w.auth.MatchesOriginal(w.tx, w.setup.args.Coordinator.SelfId()))
	current := &claudeDirectFTCurrent{
		binding: cloneDirectBinding(w.binding),
		err:     errDirectHolderRoute,
	}
	source := &claudeDirectFTSourceOwner{
		identity: identity, limits: claudeDirectFTLimits, payload: bytes.Clone(w.payload),
	}
	owner := w.executeOwner(current, source)

	// All dependency readers construct normally. The injected failure is
	// confined to the rollback of an already-refused, read-only lookup.
	_, _, reader, err := w.setup.localState(current)
	require.NoError(t, err)
	_, err = w.c.a.NativeHolderPolicy().directPolicyForOriginal(reader.current)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	reverts := w.store.reverts
	rollbackUnavailable := errors.New("qualification store: rollback unavailable")
	require.NoError(t, w.store.revertErr)
	w.store.revertErr = rollbackUnavailable
	defer func() { w.store.revertErr = nil }()

	output, err := owner.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
	require.Nil(t, output)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.ErrorIs(t, err, rollbackUnavailable)
	require.Equal(t, reverts+1, w.store.reverts)
	require.Equal(t, 1, current.bindings)
	require.Same(t, w.ctx, current.gotHeader)
	require.Equal(t, w.token, current.gotToken)
	require.Zero(t, source.verifyCalls+source.physicalCalls+source.readinessCalls+source.reserveCalls+source.finishCalls+source.readCalls)
	w.absent(t, identity)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

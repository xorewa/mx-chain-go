package drwa

import (
	"context"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Test-only retained native application from the existing component fixture.
// Cancellation arrives during the local committed-coordinate observation,
// after the retained application has been validated. No sealed role or
// remote terminal response is supplied. The retained reference must survive.
func TestDep2Round31TerminalReferenceCancellationDuringLocalRead(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	settled, err := c.readSettledApplication(w.ref)
	require.NoError(t, err)
	require.Equal(t, w.nextHash, settled.GetHeaderHash())

	c.local = &registrationLocalSource{}
	provider := w.provider.GetBlockInfoCalled
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	w.provider.GetBlockInfoCalled = func() common.BlockInfo {
		calls++
		result := provider()
		cancel()
		return result
	}
	defer func() { w.provider.GetBlockInfoCalled = provider }()

	before, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	ref := claudeRegackCloneRef(w.ref)
	records := claudeRegackCloneRecords(w.records)
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, ref), ErrRegistrationAckUnavailable)
	require.Positive(t, calls, "the cancellation must follow local observation")
	require.ErrorIs(t, ctx.Err(), context.Canceled)

	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, w.store.JournalLen())
	retained, held := w.observer.selected.Snapshot()
	require.Equal(t, ref, retained)
	require.Equal(t, records, held)
	require.Zero(t, w.observer.releaseCalls)
}

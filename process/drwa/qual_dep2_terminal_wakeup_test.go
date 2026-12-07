package drwa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Scheduler lifecycle only: a burst of notifications coalesces into one
// pending wake and cancels obsolete in-flight local work.
func TestDep2RegistrationTerminalWakeCoalesces(t *testing.T) {
	w := &RegistrationAckShardTerminalObserver{wake: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.active = cancel
	w.notify()
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.Len(t, w.wake, 1)
	w.notify()
	require.Len(t, w.wake, 1)
	<-w.wake
	require.Empty(t, w.wake)
	w.notify()
	require.Len(t, w.wake, 1)
}

// A publication or empty batch only schedules an observation. An empty
// journal has no application to settle or dismiss and remains empty.
func TestDep2RegistrationApplicationEmptyPublication(t *testing.T) {
	f := &FinalityImport{}
	f.ObserveRegistrationApplicationWriterPublication()
	require.NoError(t, f.ObserveRegistrationApplicationSettlement(nil))
	require.NoError(t, f.ObserveRegistrationApplicationDismissal(nil))

	// The test supplier is an empty local retention reader, not a source
	// of native application, membership, finality or authority.
	retention := &registrationAckSourceObserver{}
	f.registrationApplication = &registrationAckShardApplication{retention: retention}
	f.ObserveRegistrationApplicationWriterPublication()
	require.NoError(t, f.ObserveRegistrationApplicationSettlement(nil))
	w := &RegistrationAckShardTerminalObserver{wake: make(chan struct{}, 1)}
	f.registrationApplication.terminal = w
	f.ObserveRegistrationApplicationWriterPublication()
	require.Len(t, w.wake, 1)
	<-w.wake
	require.NoError(t, f.ObserveRegistrationApplicationSettlement(nil))
	require.Len(t, w.wake, 1)
	<-w.wake
	require.NoError(t, f.ObserveRegistrationApplicationDismissal(nil))
	require.Empty(t, w.wake)
	refs, err := retention.RegistrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, refs)
	require.Nil(t, retention.selected)
}

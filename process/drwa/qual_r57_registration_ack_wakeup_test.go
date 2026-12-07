package drwa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// The notification hook schedules local work only. This exercises its
// scheduler in isolation: no retained response, role, grant or proof is
// installed, and no observer worker or transaction is started.
func TestQualR57RegistrationAckPublicationCoalesces(t *testing.T) {
	owner := &FinalityImport{}
	owner.ObserveRegistrationApplicationWriterPublication()
	require.NoError(t, owner.ObserveRegistrationApplicationSettlement(nil))
	require.NoError(t, owner.ObserveRegistrationApplicationDismissal(nil))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	terminal := &RegistrationAckShardTerminalObserver{
		wake:   make(chan struct{}, 1),
		active: cancel,
	}
	// Local scheduler state only: the application has no source or
	// authority. A writer notification cannot change any journal.
	application := &registrationAckShardApplication{}
	owner.registrationApplication = application
	owner.ObserveRegistrationApplicationWriterPublication()
	application.terminal = terminal
	owner.ObserveRegistrationApplicationWriterPublication()
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.Len(t, terminal.wake, 1)
	owner.ObserveRegistrationApplicationWriterPublication()
	require.Len(t, terminal.wake, 1, "repeated notices coalesce")
	<-terminal.wake
	owner.ObserveRegistrationApplicationWriterPublication()
	require.Len(t, terminal.wake, 1, "later notice is not lost")
	require.Empty(t, application.items)
	require.Empty(t, application.pendingRoot)
}

package drwa

import (
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// TEST ONLY empty local journal service. No source evidence or authority is
// provided. A failed enumeration must not be mistaken for an empty journal.
func TestQualR50RegistrationTerminalJournalAvailability(t *testing.T) {
	offline := errors.New("local journal offline")
	journal := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{
		local: &registrationLocalSource{}, retention: journal,
		authorize: func() error { return nil },
	}
	ctx := context.Background()
	journal.refsErr = offline
	require.ErrorIs(t, c.reconcileTerminal(ctx), offline)
	journal.refsErr = nil
	require.NoError(t, c.reconcileTerminal(ctx))

	// Metadata left in a disconnected local journal is not a settled
	// application. No native owner or proof is supplied.
	journal.refs = []RegistrationAckReferenceSnapshot{{Token: []byte("local pending metadata A")}, {Token: []byte("local pending metadata B")}}
	require.ErrorIs(t, c.reconcileTerminal(ctx), ErrRegistrationAckUnavailable)
	require.Len(t, journal.refs, 2)
	journal.refs = nil
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, c.reconcileTerminal(cancelled), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, c.reconcileTerminalReference(ctx, RegistrationAckReferenceSnapshot{}), ErrRegistrationAckUnavailable)
	require.Zero(t, journal.recordReads)
	require.Zero(t, journal.releaseCalls)
	require.Nil(t, journal.selected)
}

func TestQualR50RegistrationSettledJournalAvailability(t *testing.T) {
	offline := errors.New("local record store offline")
	journal := &registrationAckSourceObserver{recordsErr: offline}
	c := &registrationAckShardApplication{owner: &FinalityImport{}, retention: journal}
	got, err := c.readSettledApplication(RegistrationAckReferenceSnapshot{})
	require.ErrorIs(t, err, offline)
	require.Nil(t, got)
	require.Equal(t, 1, journal.recordReads)
	journal.recordsErr = nil
	got, err = c.readSettledApplication(RegistrationAckReferenceSnapshot{})
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Nil(t, got)
	require.Equal(t, 2, journal.recordReads)
	require.Nil(t, journal.selected)
	require.Zero(t, journal.releaseCalls)
}

func TestQualR50RegistrationApplicationEmptyNativeLifecycle(t *testing.T) {
	offline := errors.New("local journal offline")
	journal := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{retention: journal}
	owner := &FinalityImport{registrationApplication: c}
	journal.refsErr = offline
	require.ErrorIs(t, owner.ObserveRegistrationApplicationSettlement(nil), offline)
	require.ErrorIs(t, owner.ObserveRegistrationApplicationDismissal(nil), offline)
	journal.refsErr = nil
	require.NoError(t, owner.ObserveRegistrationApplicationSettlement(nil))
	require.NoError(t, owner.ObserveRegistrationApplicationDismissal(nil))
	require.NoError(t, c.prepare(&block.HeaderV3{}, nil))
	require.NoError(t, c.commit(&block.HeaderV3{}, nil))
	require.Empty(t, c.pendingRoot)
	require.False(t, c.prepared)
	require.Empty(t, c.items)
	require.Zero(t, journal.recordReads)
	require.Nil(t, journal.selected)

	// Provisioning failure leaves both ends unbound.
	s := &RegistrationAckShardSelection{owner: &FinalityImport{}, destination: &AdminEffectFunction{}}
	require.ErrorIs(t, s.BindNativeApplicationRetention(t.TempDir()), ErrRegistrationAckUnavailable)
	require.Nil(t, s.owner.registrationApplication)
	require.Nil(t, s.destination.registrationApplication)
	target, err := s.SelectRetained(context.Background(), []byte("ordinary token"), nil)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, RegistrationAckShardTarget{}, target)
}

// The local reader cannot be constructed until its native store dependencies
// are provisioned. Nothing from an empty execution result is retained.
func TestQualR50RegistrationApplicationReaderNotProvisioned(t *testing.T) {
	journal := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{owner: &FinalityImport{}, retention: journal}
	require.Error(t, c.verifyApplicationRoot(RegistrationAckReferenceSnapshot{}, &block.ExecutionResult{}, nil))
	require.Nil(t, journal.selected)
	require.Zero(t, journal.releaseCalls)
}

// TEST ONLY: the observed enumeration returns after shutdown. The metadata
// is not a native proof and must not trigger a record access on cancellation.
type r50CancelledRegistrationJournal struct {
	registrationAckSourceObserver
	cancel context.CancelFunc
}

func (s *r50CancelledRegistrationJournal) RegistrationAckReferences() ([]RegistrationAckReferenceSnapshot, error) {
	s.cancel()
	return s.refs, nil
}

func TestQualR50RegistrationTerminalCancelledEnumeration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	journal := &r50CancelledRegistrationJournal{cancel: cancel}
	journal.refs = []RegistrationAckReferenceSnapshot{{Token: []byte("local pending metadata")}}
	c := &registrationAckShardApplication{
		local: &registrationLocalSource{}, retention: journal,
		authorize: func() error { return nil },
	}
	require.ErrorIs(t, c.reconcileTerminal(ctx), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.Len(t, journal.refs, 1)
	require.Zero(t, journal.recordReads)
	require.Zero(t, journal.releaseCalls)
}

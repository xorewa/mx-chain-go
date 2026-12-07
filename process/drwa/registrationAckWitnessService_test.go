package drwa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegistrationAckWitnessRequiresNativeOwners(t *testing.T) {
	_, err := NewRegistrationAckWitnessService(nil, nil, "")
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = (*RegistrationAckWitnessService)(nil).acquire(context.Background(), nil, nil, 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = newRegistrationLocalSource("")
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	// This is an offline unit test, with no admitted operator source mount.
	// No remote acquisition or proof construction is attempted.
	source, err := newRegistrationLocalSource(t.TempDir())
	require.NoError(t, err)
	require.ErrorIs(t, source.authorizeMeta(), ErrRegistrationAckUnavailable)
	listener, err := (*RegistrationAckWitnessService)(nil).StartPrivateRegistrationAckListener()
	require.NoError(t, err)
	require.Nil(t, listener)
	listener, err = (&RegistrationAckWitnessService{source: source}).StartPrivateRegistrationAckListener()
	require.NoError(t, err)
	require.Nil(t, listener)
	require.NoError(t, listener.Close())
	_, err = source.readCurrent(context.Background(), 0, nil, 1)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = (&RegistrationAckWitnessService{source: source}).acquire(ctx, nil, nil, 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
}

func TestRegistrationAckNativeAppliedAccountUnavailable(t *testing.T) {
	_, err := (&adminCarrier{}).readAppliedAccount(nil, nil)
	require.ErrorIs(t, err, errAdminCarrier)
}

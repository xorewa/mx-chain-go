package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// This tests read-only consumer availability, not an emergency-head writer,
// a lift, reopening an actual lifecycle or persistence of native state.
func TestQualSP254RepeatedReadOnlyEmergencyObservation(t *testing.T) {
	token := []byte("TOKEN-abcdef")
	expected := bytes.Clone(token)
	reader := &f1EmergencyReader{head: &CurrentEmergencyHead{
		Token: bytes.Clone(token), Subject: bytes.Clone(token), Scope: "TOKEN",
		Active: true, MaskEmpty: false,
	}}
	first, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.ErrorIs(t, first.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	require.Equal(t, expected, reader.got)

	// A read-only reporting supplier can be temporarily unavailable. No
	// verifier treats this as an explicit observation of inactivity.
	reader.err = errors.New("current head temporarily unavailable")
	require.ErrorIs(t, first.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	next, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.ErrorIs(t, next.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	reader.err = nil
	require.ErrorIs(t, next.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	require.Equal(t, expected, reader.got)
	require.Equal(t, expected, token)
	require.True(t, reader.head.Active)
	require.False(t, reader.head.MaskEmpty)
}

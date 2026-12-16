package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry
// 296). Owner 303's appointment expired when entry 307's one process ended.
// This test verifies its exact cryptographic bytes and the current refusal;
// it does not renew the appointment or run an activation.
func TestX57C7ExactApprovedAppointmentExpiresWithoutCurrentCustody(t *testing.T) {
	raw, err := os.ReadFile("testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	pin := sha256.Sum256(raw)
	require.Equal(t, "1617857824ab621322cc48db09460053a0f3acf8314d34741e7a4be5d6b1be9a", hex.EncodeToString(pin[:]))
	startupDigest, err := hex.DecodeString("af1f48c5d20bcc95cf380e812b751edee42bd938da40c80261959f8b1feddc67")
	require.NoError(t, err)
	var digest [32]byte
	copy(digest[:], startupDigest)
	startup := &config.DRWAInitialProgrammeStartup{RecordDigest: digest}
	verifier := NewExpiredSyntheticC7AppointmentVerifier()
	sources, err := NewPinnedC7BundleSources(raw, pin, verifier)
	require.NoError(t, err)
	require.NoError(t, verifyExactApprovedC7AppointmentEvidence(sources.(*c7BundleSources).bundle()))
	wrongStartup := *startup
	wrongStartup.RecordDigest = [32]byte{}
	require.ErrorIs(t, verifier.(*expiredSyntheticC7AppointmentVerifier).VerifyC7Bundle(
		sources.(*c7BundleSources).bundle(), C7BundleRawPin{Raw: raw, SHA256: pin}, &wrongStartup), ErrC7BundleTrust,
		"the exact appointment bytes cannot authorize another startup record")
	err = sources.VerifyC7Appointment(startup)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "expired")
	_, err = sources.C7MetachainInception(nil)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.False(t, sources.(*c7BundleSources).verified)

	// A valid transport variant is not the owner-pinned file. The constructor
	// and verifier each refuse it at their respective boundaries.
	variant := append(bytes.Clone(raw), '\n')
	_, err = NewPinnedC7BundleSources(variant, pin, NewExpiredSyntheticC7AppointmentVerifier())
	require.ErrorIs(t, err, ErrC7Bundle)
	changed, err := NewPinnedC7BundleSources(variant, sha256.Sum256(variant), NewExpiredSyntheticC7AppointmentVerifier())
	require.NoError(t, err)
	err = changed.VerifyC7Appointment(startup)
	require.ErrorIs(t, err, ErrC7BundleTrust)
	require.ErrorContains(t, err, "exact amended bundle pin")

	// The signed payload is independent of the outer file pin. A changed
	// signature is refused by the cryptographic check itself.
	bad := *sources.(*c7BundleSources).bundle()
	bad.Appointment.Evidence.Data = bytes.Clone(bad.Appointment.Evidence.Data)
	bad.Appointment.Evidence.Data[len(bad.Appointment.Evidence.Data)-5] ^= 1
	require.ErrorIs(t, verifyExactApprovedC7AppointmentEvidence(&bad), ErrC7BundleTrust)
}

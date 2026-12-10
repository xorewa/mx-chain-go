package drwa

import (
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Read-only selected structural bounds. The existing TEST ONLY profile pin
// fixture is not an authenticated resource supplier or a measured tariff.
func TestQualF1C6StructuralBoundsCurrentReadback(t *testing.T) {
	raw, err := os.ReadFile("../../config/testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	input := qualR50ProfileInput(t, raw)
	owner := &qualR50ActiveProfilePin{pin: input.Minimum.ProfileDigest}
	p, err := NewActiveProfileParams(input.Minimum, input.ProfileParams, owner)
	require.NoError(t, err)
	want := config.DRWAHolderWriterP2C01Bounds{
		AuthorityRequestBytes: 371, CertificatePreimageBytes: 655,
		WrappedProofBytes: 486, DecisionBodyBytes: 162, PendingFinalEnvelopeBytes: 353,
	}
	control := func(t *testing.T) {
		t.Helper()
		bounds, readErr := p.HolderWriterP2C01Bounds()
		require.NoError(t, readErr)
		require.Equal(t, want, bounds)
	}
	control(t)
	t.Run("stale digest", func(t *testing.T) {
		owner.pin[0] ^= 1
		bounds, readErr := p.HolderWriterP2C01Bounds()
		require.ErrorIs(t, readErr, config.ErrDRWAProfileParams)
		require.Equal(t, config.DRWAHolderWriterP2C01Bounds{}, bounds)
		owner.pin = input.Minimum.ProfileDigest
		control(t)
	})
	t.Run("unavailable current read", func(t *testing.T) {
		owner.err = errors.New("test profile read unavailable")
		bounds, readErr := p.HolderWriterP2C01Bounds()
		require.ErrorIs(t, readErr, config.ErrDRWAProfileParams)
		require.Equal(t, config.DRWAHolderWriterP2C01Bounds{}, bounds)
		owner.err = nil
		control(t)
	})
}

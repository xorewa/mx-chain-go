package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The signing preimages are framed under the record codec's byte bound. For
// every bound from the configured one down to zero, each preimage is either
// exactly the message and digest of the configured bound, or it is refused
// with no output: never a shortened or different message. There is one
// smallest bound that still gives the message, and every bound below it is
// refused.
func TestQualClosingSigningPreimagesUnderEveryRecordBound(t *testing.T) {
	c, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	configured := c.codec.maxBytes
	t.Cleanup(func() { c.codec.maxBytes = configured })
	for label, preimage := range map[string]func() ([]byte, []byte, error){
		"independent approval": func() ([]byte, []byte, error) {
			return qualR3IndependentPreimage(c, creation, ctx, 10, 90)
		},
		"admission certificate": func() ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "REGISTER_TOKEN_ADMISSION", 10, 90)
		},
		"administration certificate": func() ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
		},
	} {
		c.codec.maxBytes = configured
		message, digest, err := preimage()
		require.NoError(t, err, label)
		require.NotEmpty(t, message, label)
		require.Less(t, len(message), configured, label)
		smallest := configured
		for bound := configured - 1; bound >= 0; bound-- {
			c.codec.maxBytes = bound
			m, d, e := preimage()
			if e == nil {
				require.Equal(t, smallest, bound+1, "%s: bound %d gives the message below a refused bound", label, bound)
				require.Equal(t, message, m, "%s: bound %d", label, bound)
				require.Equal(t, digest, d, "%s: bound %d", label, bound)
				smallest = bound
				continue
			}
			require.Nil(t, m, "%s: bound %d", label, bound)
			require.Nil(t, d, "%s: bound %d", label, bound)
		}
		require.GreaterOrEqual(t, smallest, len(message), "%s: the message does not fit a bound below its own length", label)
		t.Logf("%s: message %d bytes, smallest bound %d of %d", label, len(message), smallest, configured)
	}
}

// The same for the bootstrap admission and possession proofs: under the record
// bounds from the configured one down to zero the exact request either
// verifies or is refused, the store is never changed, and below the first
// refused bound every tried bound refuses. Every thirteenth bound is tried,
// and every single bound around the place where refusal begins.
func TestQualClosingBootstrapProofsUnderEveryRecordBound(t *testing.T) {
	w := newClosingProofWorld(t)
	configured := w.c.codec.maxBytes
	t.Cleanup(func() { w.c.codec.maxBytes = configured })
	require.NoError(t, w.verify(w.in, w.admission, w.pa))
	root, err := w.f.store.RootHash()
	require.NoError(t, err)
	journal := w.f.store.JournalLen()
	verifies := func(bound int) bool {
		w.c.codec.maxBytes = bound
		verified := w.verify(w.in, w.admission, w.pa) == nil
		after, rootErr := w.f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, "bound %d", bound)
		require.Equal(t, journal, w.f.store.JournalLen(), "bound %d", bound)
		return verified
	}
	firstRefused := -1
	for bound := configured; bound >= 0; bound -= 13 {
		if verifies(bound) {
			require.Equal(t, -1, firstRefused, "bound %d verifies below the refused bound %d", bound, firstRefused)
		} else if firstRefused < 0 {
			firstRefused = bound
		}
	}
	require.Positive(t, firstRefused, "some bound refuses")
	require.False(t, verifies(0))
	smallest := firstRefused + 13
	for bound := firstRefused + 12; bound >= firstRefused-13 && bound >= 0; bound-- {
		if verifies(bound) {
			require.Equal(t, smallest, bound+1, "bound %d verifies below a refused bound", bound)
			smallest = bound
		}
	}
	require.Greater(t, smallest, firstRefused)
	t.Logf("smallest verifying bound %d of %d", smallest, configured)
	w.c.codec.maxBytes = configured
	require.NoError(t, w.verify(w.in, w.admission, w.pa))
}

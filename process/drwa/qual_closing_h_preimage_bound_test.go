package drwa

import (
	"bytes"
	"runtime"
	"sync"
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
	for label, preimage := range map[string]func(*registrationApprovalCodec) ([]byte, []byte, error){
		"independent approval": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return qualR3IndependentPreimage(c, creation, ctx, 10, 90)
		},
		"admission certificate": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "REGISTER_TOKEN_ADMISSION", 10, 90)
		},
		"administration certificate": func(c *registrationApprovalCodec) ([]byte, []byte, error) {
			return c.authorityCertificatePreimage(creation, ctx, "PROGRAM_ADMINISTRATION", 10, 90)
		},
	} {
		message, digest, err := preimage(c)
		require.NoError(t, err, label)
		require.NotEmpty(t, message, label)
		require.Less(t, len(message), configured, label)
		// The bounds below the configured one are evaluated in parallel over
		// disjoint ranges, each on its own copy of the codec with only the
		// record bound lowered (each bound once, checked); every assertion is
		// then made here, in the original descending order.
		results := closingHBoundSweep(t, configured, func(bound int) closingHBoundResult {
			own, records := *c, *c.codec
			records.maxBytes = bound
			own.codec = &records
			m, d, e := preimage(&own)
			return closingHBoundResult{err: e, sameMessage: bytes.Equal(message, m), sameDigest: bytes.Equal(digest, d),
				nilMessage: m == nil, nilDigest: d == nil}
		})
		smallest := configured
		for bound := configured - 1; bound >= 0; bound-- {
			r := results[bound]
			if r.err == nil {
				require.Equal(t, smallest, bound+1, "%s: bound %d gives the message below a refused bound", label, bound)
				require.True(t, r.sameMessage, "%s: bound %d", label, bound)
				require.True(t, r.sameDigest, "%s: bound %d", label, bound)
				smallest = bound
				continue
			}
			require.True(t, r.nilMessage, "%s: bound %d", label, bound)
			require.True(t, r.nilDigest, "%s: bound %d", label, bound)
		}
		require.GreaterOrEqual(t, smallest, len(message), "%s: the message does not fit a bound below its own length", label)
		t.Logf("%s: message %d bytes, smallest bound %d of %d", label, len(message), smallest, configured)
	}
	require.Equal(t, configured, c.codec.maxBytes, "the shared codec is never changed")
}

// closingHBoundResult is one bound's outcome, recorded by a sweep worker and
// asserted afterwards on the test goroutine.
type closingHBoundResult struct {
	err                     error // the preimage's error under the bound
	sameMessage, sameDigest bool  // equal to the configured bound's message and digest
	nilMessage, nilDigest   bool  // no output
}

// closingHBoundSweep evaluates every bound from count-1 down to 0 in
// parallel, each worker over one disjoint contiguous range, and returns the
// outcomes indexed by bound. It checks that every bound was evaluated exactly
// once, so that none is dropped and none repeated.
func closingHBoundSweep(t *testing.T, count int, eval func(bound int) closingHBoundResult) []closingHBoundResult {
	t.Helper()
	require.Positive(t, count)
	results := make([]closingHBoundResult, count)
	visits := make([]int, count)
	workers := runtime.GOMAXPROCS(0)
	if workers > count {
		workers = count
	}
	var wait sync.WaitGroup
	for w := 0; w < workers; w++ {
		from, to := w*count/workers, (w+1)*count/workers
		wait.Add(1)
		go func() {
			defer wait.Done()
			for bound := to - 1; bound >= from; bound-- {
				results[bound] = eval(bound)
				visits[bound]++
			}
		}()
	}
	wait.Wait()
	for bound, n := range visits {
		require.Equal(t, 1, n, "bound %d evaluated %d times", bound, n)
	}
	return results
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

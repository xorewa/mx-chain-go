package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TEST ONLY: lengths from the independently reviewed entry-257 structural
// geometry, not account state, certificates, a profile or a live writer.
// This checks only data dimensions, without constructing any operation.
func TestQualR50Entry275C01ResourceProjection(t *testing.T) {
	bounds := syntheticC01WriterResourceBounds{
		limits:                 scopedAuthorityLimits{bytes: 371},
		canonicalPreimageBytes: 655, wrappedProofBytes: 486,
		decisionBytes: 162, pendingFinalEnvelopeBytes: 353,
	}
	atLimit := syntheticC01WriterResourceProjection{
		requestBytes: 371, canonicalPreimageBytes: 655, wrappedProofBytes: 486,
		decisionBytes: 162, pendingFinalEnvelopeBytes: 353,
	}
	require.NoError(t, validateC01WriterResourceProjection(bounds, atLimit))
	require.ErrorIs(t, validateC01WriterResourceProjection(syntheticC01WriterResourceBounds{}, atLimit), ErrHolderDecisionAdmission)
	require.ErrorIs(t, validateC01WriterResourceProjection(bounds, syntheticC01WriterResourceProjection{}), ErrHolderDecisionAdmission)
	for _, tc := range []struct {
		name      string
		limit     int
		setLength func(*syntheticC01WriterResourceProjection, int)
		omitBound func(*syntheticC01WriterResourceBounds)
	}{
		{"request", 371, func(p *syntheticC01WriterResourceProjection, n int) { p.requestBytes = n }, func(b *syntheticC01WriterResourceBounds) { b.limits.bytes = 0 }},
		{"preimage", 655, func(p *syntheticC01WriterResourceProjection, n int) { p.canonicalPreimageBytes = n }, func(b *syntheticC01WriterResourceBounds) { b.canonicalPreimageBytes = 0 }},
		{"proof", 486, func(p *syntheticC01WriterResourceProjection, n int) { p.wrappedProofBytes = n }, func(b *syntheticC01WriterResourceBounds) { b.wrappedProofBytes = 0 }},
		{"decision", 162, func(p *syntheticC01WriterResourceProjection, n int) { p.decisionBytes = n }, func(b *syntheticC01WriterResourceBounds) { b.decisionBytes = 0 }},
		{"envelope", 353, func(p *syntheticC01WriterResourceProjection, n int) { p.pendingFinalEnvelopeBytes = n }, func(b *syntheticC01WriterResourceBounds) { b.pendingFinalEnvelopeBytes = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := atLimit
			tc.setLength(&p, tc.limit-1)
			require.NoError(t, validateC01WriterResourceProjection(bounds, p))
			for _, invalid := range []int{-1, 0, tc.limit + 1} {
				tc.setLength(&p, invalid)
				require.ErrorIs(t, validateC01WriterResourceProjection(bounds, p), ErrHolderDecisionAdmission)
			}
			missing := bounds
			tc.omitBound(&missing)
			require.ErrorIs(t, validateC01WriterResourceProjection(missing, atLimit), ErrHolderDecisionAdmission)
		})
	}
}

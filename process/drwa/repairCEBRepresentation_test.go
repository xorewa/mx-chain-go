package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRepairCEBIndependentRepresentationObservation(t *testing.T) {
	codec := sp238CEBCodec(t)
	for _, vector := range sp238CEBVectors(t) {
		t.Run(vector.Name, func(t *testing.T) {
			// The bytes and expected authority/dependency counts come
			// from the retained independently generated format vector.
			raw := sp238Hex(t, vector.Body)
			a, err := decodeCEB(codec, raw)
			require.NoError(t, err)
			b, err := decodeCEB(codec, append([]byte(nil), raw...))
			require.NoError(t, err)
			want := vector.body(t)
			refCount := len(want.authorities) + 1 + len(want.dependencies)
			expected := repairCEBRepresentationObservation{
				business: repairCEBBusinessObservation{true, true, true, true, true, true, true, true, true},
				epoch:    true, metadataSchema: true, gasProfile: true, commitments: true,
				manifest:   repairReferenceObservation{1, 1, 1},
				references: repairReferenceObservation{refCount, refCount, refCount},
			}
			observed, err := observeRepairCEBRepresentation(a, b)
			require.NoError(t, err)
			require.Equal(t, expected, observed)
			got, err := observeRepairCEBRepresentation(a, nil)
			require.ErrorIs(t, err, errRepairCEBBusinessUnavailable)
			require.Equal(t, repairCEBRepresentationObservation{}, got)
			after, err := encodeCEB(codec, a)
			require.NoError(t, err)
			require.Equal(t, raw, after)
		})
	}
}

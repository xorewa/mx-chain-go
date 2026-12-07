package config

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test-scoped data only: presence is not authentication, appointment, or a
// release approval. An ordinary omitted record stays absent.
func TestQualR17ReleaseBinaryPresence(t *testing.T) {
	syntheticDigest := [32]byte{1}
	for _, tc := range []struct {
		name    string
		digest  [32]byte
		size    int64
		present bool
	}{
		{"ordinary-absent", [32]byte{}, 0, false},
		{"missing-digest", [32]byte{}, 1, false},
		{"missing-size", syntheticDigest, 0, false},
		{"negative-size", syntheticDigest, -1, false},
		{"present-data", syntheticDigest, 1, true},
		{"present-wide-data", syntheticDigest, math.MaxInt64, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := DRWAStartupReleaseBinary{Digest: tc.digest, Bytes: tc.size}
			before := record
			require.Equal(t, tc.present, record.Present())
			require.Equal(t, before, record, "presence observation is read-only")
		})
	}
}

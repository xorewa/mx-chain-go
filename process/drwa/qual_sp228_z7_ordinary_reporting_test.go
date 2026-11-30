package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Reconcile the existing detached aggregate's actual encoded bytes with the
// independent historic footprint, and read back the two categories from the
// same representation. No admission, action, authority or account is used.
func TestQualSP228Z7DetachedReportingReadback(t *testing.T) {
	g := &governedActionRecords{
		codec: &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096},
		total: 5, ordinary: 2, protected: 3,
	}
	// Existing synthetic fixture dimensions and independently measured ordinary
	// shape sizes are not selected release capacity or work/funding limits.
	for _, tc := range []struct {
		name                string
		categories          []bool
		ordinary, protected int
		encodedBytes        uint64
	}{
		{"empty", nil, 0, 0, 56},
		{"one_ordinary", []bool{false}, 1, 0, 95},
		{"two_ordinary", []bool{false, false}, 2, 0, 134},
		{"mixed_snapshot", []bool{false, true}, 1, 1, 134},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := make([]governedActionMember, 0, len(tc.categories))
			for i, category := range tc.categories {
				id := make([]byte, 32)
				id[0] = byte(i + 1)
				entries = append(entries, governedActionMember{id: id, protected: category})
			}
			encoded, err := g.aggregate(entries)
			require.NoError(t, err)
			require.Len(t, encoded, int(tc.encodedBytes))
			measurement, ok := governedActionAggregateEncodedBytes(uint64(len(tc.categories)), 32, 4096)
			require.True(t, ok)
			require.Equal(t, tc.encodedBytes, measurement)
			detached := bytes.Clone(encoded)
			decoded, err := g.members(encoded)
			require.NoError(t, err)
			require.Equal(t, entries, decoded)
			ordinary, protected := 0, 0
			for _, entry := range decoded {
				if entry.protected {
					protected++
				} else {
					ordinary++
				}
			}
			require.Equal(t, tc.ordinary, ordinary)
			require.Equal(t, tc.protected, protected)
			require.Equal(t, len(entries), ordinary+protected)
			if len(decoded) > 0 {
				decoded[0].id[0] = 42
				require.Equal(t, byte(1), entries[0].id[0])
			}
			require.Equal(t, detached, encoded)
		})
	}
}

package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Construction-time dependency errors must be returned as errors, not
// exceptions. These are detached serializer tests, no account effects.
func TestQualR50SP278SupplyEvidenceCodecDependencies(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	x := qualSP278Binding(1)
	raw, err := x.encode(codec)
	require.NoError(t, err)
	digest := codec.hasher.Compute("fixture record label")
	missingHasher := *codec
	missingHasher.hasher = nil
	missingMarshaller := *codec
	missingMarshaller.marshaller = nil
	for _, invalid := range []*registrationRecords{nil, &missingHasher, &missingMarshaller} {
		encoded, err := x.encode(invalid)
		require.ErrorIs(t, err, errSupplyEvidence)
		require.Nil(t, encoded)
		key, value, err := supplyEvidenceItem(invalid, raw, big.NewInt(0), digest)
		require.ErrorIs(t, err, errSupplyEvidence)
		require.Nil(t, key)
		require.Nil(t, value)
	}
	// An actual zero cumulative amount is valid, and has its own empty
	// integer byte field, not the missing-quantity error above.
	key, value, err := supplyEvidenceItem(codec, raw, big.NewInt(0), digest)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	fields, err := codec.unframeBatch(true, value, 3)
	require.NoError(t, err)
	require.Equal(t, codec.hasher.Compute(string(raw)), fields[0])
	require.Empty(t, fields[1])
	require.Equal(t, digest, fields[2])
}

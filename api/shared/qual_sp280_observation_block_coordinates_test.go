package shared

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/stretchr/testify/require"
)

func TestQualSP280ExperimentalSuppliedAsOfBlock(t *testing.T) {
	hash := strings.Repeat("12", 32)
	for _, tc := range []struct {
		name  string
		block api.Block
		nonce string
		round string
		shard uint32
	}{
		{"explicit zero", api.Block{Hash: hash}, "0", "0", 0},
		{"full width", api.Block{Hash: hash, Nonce: 9007199254740993, Round: 18446744073709551615, Shard: 4294967295, TimestampMs: 456}, "9007199254740993", "18446744073709551615", 4294967295},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provenance, err := ObservationProvenanceFromSuppliedAsOfBlock(&tc.block)
			require.NoError(t, err)
			require.NotNil(t, provenance)
			require.Equal(t, ObservationHash(hash), *provenance.AsOfBlockHash)
			require.Equal(t, ObservationUInt64(tc.nonce), *provenance.AsOfBlockNonce)
			require.Equal(t, ObservationUInt64(tc.round), *provenance.AsOfBlockRound)
			require.Equal(t, tc.shard, *provenance.AsOfShard)
			require.Nil(t, provenance.ObservedAtMs)
			require.Nil(t, provenance.ProducerID)
			require.Nil(t, provenance.ProducerVersion)
			require.Nil(t, provenance.ProducerCommitID)

			// The detached provenance has exactly the existing display shape.
			wire, err := json.Marshal(provenance)
			require.NoError(t, err)
			var decoded PublicObservationProvenance
			require.NoError(t, json.Unmarshal(wire, &decoded))
			require.Equal(t, *provenance, decoded)

			// Changing the original DTO does not change copied coordinates.
			tc.block.Shard = 1
			tc.block.Hash = ""
			require.Equal(t, tc.shard, *provenance.AsOfShard)
			require.Equal(t, ObservationHash(hash), *provenance.AsOfBlockHash)
		})
	}
}

func TestQualSP280ExperimentalSuppliedAsOfBlockAbsent(t *testing.T) {
	provenance, err := ObservationProvenanceFromSuppliedAsOfBlock(nil)
	require.NoError(t, err)
	require.Nil(t, provenance)

	provenance, err = ObservationProvenanceFromSuppliedAsOfBlock(&api.Block{Round: 123})
	require.ErrorIs(t, err, ErrMalformedObservation)
	require.Nil(t, provenance)
}

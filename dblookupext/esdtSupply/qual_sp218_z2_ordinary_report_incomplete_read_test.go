package esdtSupply

import (
	"github.com/stretchr/testify/require"
	"io"
	"math/big"
	"testing"
)

// A short read is an ordinary file/report transfer error. Use only a record
// produced by the public serializer, with a single byte missing at its end;
// do not construct protocol inputs, access storage or execute token operations.
func TestQualSP218Z2OrdinarySupplyReportIncompleteRead(t *testing.T) {
	type reportDTO interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
	}
	for _, tc := range []struct {
		name   string
		input  reportDTO
		output func() reportDTO
	}{
		{"processed_nonce", &ProcessedBlockNonce{Nonce: 312}, func() reportDTO { return &ProcessedBlockNonce{} }},
		{"supply_amounts", &SupplyESDT{Supply: big.NewInt(500), Minted: big.NewInt(500), Burned: big.NewInt(0)}, func() reportDTO { return &SupplyESDT{} }},
		{"recomputed_label", &SupplyESDT{Supply: big.NewInt(500), Minted: big.NewInt(500), Burned: big.NewInt(0), RecomputedSupply: true}, func() reportDTO { return &SupplyESDT{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := tc.input.Marshal()
			require.NoError(t, err)
			require.Greater(t, len(wire), 1)
			complete := tc.output()
			require.NoError(t, complete.Unmarshal(wire))
			roundtrip, err := complete.Marshal()
			require.NoError(t, err)
			require.Equal(t, wire, roundtrip)
			require.ErrorIs(t, tc.output().Unmarshal(wire[:len(wire)-1]), io.ErrUnexpectedEOF)
		})
	}
}

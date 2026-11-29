package common_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Optional numeric display fields remain explicit nulls; named byte series
// are rendered as hex, even inside a repeatedly presented aggregate.
func TestQualSP218Z2OrdinaryPrettyOptionalValues(t *testing.T) {
	t.Parallel()

	type displayBytes []byte
	type reportRow struct {
		Label string       `json:"label,omitempty"`
		Bytes displayBytes `json:"bytes"`
		Value *big.Float   `json:"value,omitempty"`
		Ratio *big.Rat     `json:"ratio,omitempty"`
	}
	rows := []reportRow{
		{Label: "sample", Bytes: displayBytes{0, 0x7a}, Value: big.NewFloat(1.25), Ratio: big.NewRat(3, 8)},
		{},
	}
	got, err := common.PrettifyStruct(rows)
	require.NoError(t, err)
	require.Equal(t, `[{"bytes":"007a","label":"sample","ratio":"3/8","value":"1.25"},{"bytes":"","label":"","ratio":null,"value":null}]`, got)
}

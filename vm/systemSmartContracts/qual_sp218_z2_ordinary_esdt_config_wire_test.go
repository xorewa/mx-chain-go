package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// This is an in-memory representation check, not a configuration installation
// or a system contract invocation. The scalar fields are fixture data only.
func TestQualSP218Z2OrdinaryESDTConfigWireDTO(t *testing.T) {
	input := &ESDTConfig{
		BaseIssuingCost:    big.NewInt(75),
		MinTokenNameLength: 3,
		MaxTokenNameLength: 20,
	}

	// Field 2 is the positive big integer; fields 3 and 4 are uint32s.
	want := []byte{0x12, 2, 0, 75, 0x18, 3, 0x20, 20}
	require.Equal(t, len(want), input.Size())
	wire, err := input.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, wire)

	buf := make([]byte, len(want))
	n, err := input.MarshalTo(buf)
	require.NoError(t, err)
	require.Equal(t, len(want), n)
	require.Equal(t, want, buf)

	var decoded ESDTConfig
	require.NoError(t, decoded.Unmarshal(wire))
	require.Equal(t, "75", decoded.GetBaseIssuingCost().String())
	require.Equal(t, uint32(3), decoded.GetMinTokenNameLength())
	require.Equal(t, uint32(20), decoded.GetMaxTokenNameLength())
	require.True(t, input.Equal(&decoded))
	require.True(t, input.Equal(decoded))
	reencoded, err := decoded.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, reencoded)
}

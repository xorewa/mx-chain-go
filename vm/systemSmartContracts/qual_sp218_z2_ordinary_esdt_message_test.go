package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Verify the generated message interfaces of detached public metadata DTOs.
// No account, contract, configuration installation or execution is involved.
func TestQualSP218Z2OrdinaryESDTMessageInterface(t *testing.T) {
	type message interface {
		Reset()
		Descriptor() ([]byte, []int)
		XXX_Marshal([]byte, bool) ([]byte, error)
		XXX_Unmarshal([]byte) error
		XXX_Size() int
		GetTokenName() []byte
		GetNumDecimals() uint32
	}
	wire := []byte{0x12, 4, 'I', 'r', 'i', 's', 0x6a, 2, 0, 9, 0x72, 2, 0, 1, 0x78, 6}
	for _, tc := range []struct {
		name  string
		value message
	}{
		{"v1", &ESDTDataV1{}},
		{"v2", &ESDTDataV2{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta, index := tc.value.Descriptor()
			require.NotEmpty(t, meta)
			require.Len(t, index, 1)
			require.NoError(t, tc.value.XXX_Unmarshal(wire))
			require.Equal(t, []byte("Iris"), tc.value.GetTokenName())
			require.Equal(t, uint32(6), tc.value.GetNumDecimals())
			require.Equal(t, len(wire), tc.value.XXX_Size())
			for _, deterministic := range []bool{false, true} {
				got, err := tc.value.XXX_Marshal(make([]byte, len(wire)), deterministic)
				require.NoError(t, err)
				require.Equal(t, wire, got)
			}
			tc.value.Reset()
			require.Empty(t, tc.value.GetTokenName())
			require.Zero(t, tc.value.GetNumDecimals())
		})
	}
}

func TestQualSP218Z2OrdinaryESDTConfigMessageInterface(t *testing.T) {
	// Only scalar message representation, not a configuration value or decision.
	var value ESDTConfig
	wire := []byte{0x12, 2, 0, 75, 0x18, 3, 0x20, 20}
	meta, index := value.Descriptor()
	require.NotEmpty(t, meta)
	require.Len(t, index, 1)
	require.NoError(t, value.XXX_Unmarshal(wire))
	require.Equal(t, big.NewInt(75), value.GetBaseIssuingCost())
	require.Equal(t, len(wire), value.XXX_Size())
	got, err := value.XXX_Marshal(make([]byte, len(wire)), true)
	require.NoError(t, err)
	require.Equal(t, wire, got)
	value.Reset()
	require.Zero(t, value.GetMinTokenNameLength())
}

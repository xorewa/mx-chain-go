package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Explicit empty bytes and absent bytes have the same ordinary protobuf
// value. Read valid explicit-empty fields and verify canonical re-encoding.
// All inputs are detached values, with no account or role data.
func TestQualSP218Z2OrdinaryESDTExplicitEmptyWire(t *testing.T) {
	type metadata interface {
		Unmarshal([]byte) error
		Marshal() ([]byte, error)
		Size() int
		GetOwnerAddress() []byte
		GetTokenName() []byte
		GetTickerName() []byte
		GetTokenType() []byte
	}
	literal := []byte{0x0a, 0, 0x12, 0, 0x1a, 0, 0x22, 0, 0x6a, 1, 0, 0x72, 1, 0}
	canonical := []byte{0x6a, 1, 0, 0x72, 1, 0}
	for _, tc := range []struct {
		name  string
		value metadata
	}{
		{"v1", &ESDTDataV1{}},
		{"v2", &ESDTDataV2{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.value.Unmarshal(literal))
			for _, field := range [][]byte{tc.value.GetOwnerAddress(), tc.value.GetTokenName(), tc.value.GetTickerName(), tc.value.GetTokenType()} {
				require.NotNil(t, field)
				require.Empty(t, field)
			}
			got, err := tc.value.Marshal()
			require.NoError(t, err)
			require.Equal(t, canonical, got)
			require.Equal(t, len(canonical), tc.value.Size())
		})
	}

	var config ESDTConfig
	require.NoError(t, config.Unmarshal([]byte{0x0a, 0, 0x12, 1, 0}))
	require.NotNil(t, config.GetOwnerAddress())
	require.Empty(t, config.GetOwnerAddress())
	configWire, err := config.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x12, 1, 0}, configWire)

	var labels ESDTRoles
	require.NoError(t, labels.Unmarshal([]byte{0x0a, 0}))
	require.NotNil(t, labels.GetAddress())
	require.Empty(t, labels.GetAddress())
	labelWire, err := labels.Marshal()
	require.NoError(t, err)
	require.Empty(t, labelWire)
}

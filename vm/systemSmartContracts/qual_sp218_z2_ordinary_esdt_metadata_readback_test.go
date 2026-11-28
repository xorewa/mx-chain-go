package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Read a detached ordinary metadata record. The literal wire representation
// contains only the common public label, type, amount and decimal fields.
func TestQualSP218Z2OrdinaryESDTMetadataWireReadback(t *testing.T) {
	type readableMetadata interface {
		Unmarshal([]byte) error
		Marshal() ([]byte, error)
		GetTokenName() []byte
		GetTickerName() []byte
		GetTokenType() []byte
		GetMintedValue() *big.Int
		GetBurntValue() *big.Int
		GetNumDecimals() uint32
	}
	wire := []byte{
		0x12, 6, 'O', 'r', 'c', 'h', 'i', 'd',
		0x1a, 3, 'O', 'R', 'C',
		0x22, 12, 'F', 'u', 'n', 'g', 'i', 'b', 'l', 'e', 'E', 'S', 'D', 'T',
		0x6a, 3, 0, 2, 1, // minted: 513
		0x72, 2, 0, 19, // burnt: 19
		0x78, 6, // decimals: 6
	}
	for _, tc := range []struct {
		name string
		dto  readableMetadata
	}{
		{"v1", &ESDTDataV1{}},
		{"v2", &ESDTDataV2{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.dto.Unmarshal(wire))
			require.Equal(t, []byte("Orchid"), tc.dto.GetTokenName())
			require.Equal(t, []byte("ORC"), tc.dto.GetTickerName())
			require.Equal(t, []byte("FungibleESDT"), tc.dto.GetTokenType())
			require.Equal(t, big.NewInt(513), tc.dto.GetMintedValue())
			require.Equal(t, big.NewInt(19), tc.dto.GetBurntValue())
			require.Equal(t, uint32(6), tc.dto.GetNumDecimals())
			encoded, err := tc.dto.Marshal()
			require.NoError(t, err)
			require.Equal(t, wire, encoded)
		})
	}
}

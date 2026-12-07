package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Owner215 field grammar only. All argument labels (including VERSION) are
// deliberately inert, not addresses, hashes, coordinates or transfer bytes.
// Neither frame can be decoded as an admissible native terminal record.
func TestQualF6Owner215InertTerminalLayouts(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	codec := sp238Gate(t, store).codec
	cases := []struct {
		kind     string
		labels   [][]byte
		expected string
	}{
		{directFTSettlementResult, [][]byte{[]byte("V"), []byte("E"), []byte("C"), []byte("D"), []byte("SETTLED")},
			"DRWASettlementReceipt@56@45@43@44@534554544c4544"},
		{directFTRefundResult, [][]byte{[]byte("V"), []byte("E"), []byte("C"), []byte("D"), []byte("B"), []byte("S")},
			"DRWARefundEnvelope@56@45@43@44@42@53"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			raw, err := encodeDirectFTTerminalFields(tc.kind, tc.labels, len(tc.expected))
			require.NoError(t, err)
			require.Equal(t, tc.expected, string(raw))
			_, err = encodeDirectFTTerminalFields(tc.kind, tc.labels, len(tc.expected)-1)
			require.Error(t, err)
			_, err = decodeDirectFTTerminal(codec, raw, directFTTerminalLimits{dataBytes: len(raw), baselineBytes: 1})
			require.Error(t, err)
			_, err = decodeDirectFTTerminal(codec, raw, directFTTerminalLimits{})
			require.Error(t, err)
		})
	}
}

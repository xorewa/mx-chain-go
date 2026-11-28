package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Only the detached receipt/SCR reporting DTO is exercised. Labels are
// synthetic, and no index, transaction, storage, or execution component is used.
func TestQualSP218Z2OrdinaryReceiptIndexWireDTO(t *testing.T) {
	report := &ResultsHashesByTxHash{
		ReceiptsHash: []byte("r"),
		ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{
			{Epoch: 9, ScResultsHashes: [][]byte{[]byte("a"), []byte("b")}},
		},
	}
	want := []byte{0x0a, 0x01, 'r', 0x12, 0x08, 0x08, 0x09, 0x12, 0x01, 'a', 0x12, 0x01, 'b'}
	wire, err := report.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, wire)
	require.Equal(t, len(want), report.Size())

	var decoded ResultsHashesByTxHash
	require.NoError(t, decoded.Unmarshal(wire))
	require.Equal(t, []byte("r"), decoded.GetReceiptsHash())
	require.Len(t, decoded.GetScResultsHashesAndEpoch(), 1)
	nested := decoded.GetScResultsHashesAndEpoch()[0]
	require.EqualValues(t, 9, nested.GetEpoch())
	require.Equal(t, [][]byte{[]byte("a"), []byte("b")}, nested.GetScResultsHashes())
	encoded, err := decoded.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, encoded)
}

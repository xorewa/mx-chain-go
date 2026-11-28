package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Confirm the ordinary in-memory epoch-report representation for an epoch
// beyond a single-byte protobuf varint. No index or receipt processor is used.
func TestQualSP218Z2OrdinaryReceiptReportWideEpoch(t *testing.T) {
	epoch := &ScResultsHashesAndEpoch{Epoch: 300, ScResultsHashes: [][]byte{[]byte("r")}}
	report := &ResultsHashesByTxHash{
		ReceiptsHash:            []byte("q"),
		ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{epoch},
	}
	want := []byte{0x0a, 1, 'q', 0x12, 6, 0x08, 0xac, 0x02, 0x12, 1, 'r'}
	raw, err := report.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, raw)
	require.Equal(t, len(want), report.Size())

	var decoded ResultsHashesByTxHash
	require.NoError(t, decoded.Unmarshal(raw))
	require.Equal(t, []byte("q"), decoded.GetReceiptsHash())
	require.Len(t, decoded.GetScResultsHashesAndEpoch(), 1)
	require.EqualValues(t, 300, decoded.GetScResultsHashesAndEpoch()[0].GetEpoch())
	require.Equal(t, [][]byte{[]byte("r")}, decoded.GetScResultsHashesAndEpoch()[0].GetScResultsHashes())

	var absentReport *ResultsHashesByTxHash
	var absentEpoch *ScResultsHashesAndEpoch
	require.Nil(t, absentReport.GetReceiptsHash())
	require.Nil(t, absentReport.GetScResultsHashesAndEpoch())
	require.Zero(t, absentEpoch.GetEpoch())
	require.Nil(t, absentEpoch.GetScResultsHashes())
}

package dblookupext

import (
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/require"
)

// Ordinary report display, comparison and standard message representation.
// These are detached labels; no receipt index or transaction processor is used.
func TestQualSP218Z2OrdinaryReceiptReportDisplay(t *testing.T) {
	nested := &ScResultsHashesAndEpoch{Epoch: 9, ScResultsHashes: [][]byte{[]byte("r")}}
	report := &ResultsHashesByTxHash{
		ReceiptsHash: []byte("q"), ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{nested},
	}
	require.Equal(t, "&ScResultsHashesAndEpoch{Epoch:9,ScResultsHashes:[[114]],}", nested.String())
	require.Equal(t, "&ResultsHashesByTxHash{ReceiptsHash:[113],ScResultsHashesAndEpoch:[]*ScResultsHashesAndEpoch{&ScResultsHashesAndEpoch{Epoch:9,ScResultsHashes:[[114]],},},}", report.String())
	require.Equal(t, "&dblookupext.ScResultsHashesAndEpoch{Epoch: 0x9,\nScResultsHashes: [][]uint8{[]uint8{0x72}},\n}", nested.GoString())
	require.Contains(t, report.GoString(), "ReceiptsHash: []byte{0x71}")

	for _, tc := range []struct {
		msg     proto.Message
		decoded proto.Message
		name    string
		index   int
		wire    []byte
	}{
		{nested, &ScResultsHashesAndEpoch{}, "proto.ScResultsHashesAndEpoch", 0, []byte{0x08, 9, 0x12, 1, 'r'}},
		{report, &ResultsHashesByTxHash{}, "proto.ResultsHashesByTxHash", 1, []byte{0x0a, 1, 'q', 0x12, 5, 0x08, 9, 0x12, 1, 'r'}},
	} {
		require.Equal(t, tc.name, proto.MessageName(tc.msg))
		require.Equal(t, len(tc.wire), proto.Size(tc.msg))
		raw, err := proto.Marshal(tc.msg)
		require.NoError(t, err)
		require.Equal(t, tc.wire, raw)
		require.NoError(t, proto.Unmarshal(raw, tc.decoded))
		require.Equal(t, tc.msg, tc.decoded)
		desc, indices := tc.msg.(interface{ Descriptor() ([]byte, []int) }).Descriptor()
		require.Equal(t, []int{tc.index}, indices)
		require.Equal(t, proto.FileDescriptor("resultsHashesByTxHash.proto"), desc)
	}
	copyNested := &ScResultsHashesAndEpoch{Epoch: 9, ScResultsHashes: [][]byte{[]byte("r")}}
	copyReport := &ResultsHashesByTxHash{ReceiptsHash: []byte("q"), ScResultsHashesAndEpoch: []*ScResultsHashesAndEpoch{copyNested}}
	require.True(t, nested.Equal(copyNested))
	require.True(t, nested.Equal(*copyNested))
	require.True(t, report.Equal(copyReport))
	require.True(t, report.Equal(*copyReport))
}

package dblookupext

import (
	"github.com/stretchr/testify/require"
	"io"
	"testing"
)

// A short read is an ordinary file/report transfer error. Use only a record
// produced by the public serializer, with a single byte missing at its end;
// do not construct protocol inputs, access storage or execute token operations.
func TestQualSP218Z2OrdinaryHistoryReportIncompleteRead(t *testing.T) {
	type reportDTO interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
	}
	for _, tc := range []struct {
		name   string
		input  reportDTO
		output func() reportDTO
	}{
		{"epoch", &EpochByHash{Epoch: 312}, func() reportDTO { return &EpochByHash{} }},
		{"round", &MiniblockMetadata{Round: 312}, func() reportDTO { return &MiniblockMetadata{} }},
		{"header_nonce", &MiniblockMetadata{HeaderNonce: 513}, func() reportDTO { return &MiniblockMetadata{} }},
		{"source_shard", &MiniblockMetadata{SourceShardID: 2}, func() reportDTO { return &MiniblockMetadata{} }},
		{"destination_shard", &MiniblockMetadata{DestinationShardID: 3}, func() reportDTO { return &MiniblockMetadata{} }},
		{"metadata_epoch", &MiniblockMetadata{Epoch: 512}, func() reportDTO { return &MiniblockMetadata{} }},
		{"receipt_label", &ResultsHashesByTxHash{ReceiptsHash: []byte("receipt-label")}, func() reportDTO { return &ResultsHashesByTxHash{} }},
		{"results_epoch", &ScResultsHashesAndEpoch{Epoch: 512}, func() reportDTO { return &ScResultsHashesAndEpoch{} }},
		{"results_display_label", &ScResultsHashesAndEpoch{ScResultsHashes: [][]byte{[]byte("result-label")}}, func() reportDTO { return &ScResultsHashesAndEpoch{} }},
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

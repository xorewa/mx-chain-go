package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Standard well-formed later display extensions preserve known DTO data.
// Only detached generated representations; no history lookup or runtime.
func TestQualSP218Z2OrdinaryHistoryReportForwardWire(t *testing.T) {
	type record interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
	}
	extensions := []struct {
		name string
		wire []byte
	}{
		{"integer", []byte{0xa0, 6, 0x96, 1}},
		{"fixed64", []byte{0xa9, 6, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"text", []byte{0xb2, 6, 2, 'o', 'k'}},
		{"fixed32", []byte{0xbd, 6, 1, 2, 3, 4}},
	}
	for _, tc := range []struct {
		name  string
		make  func() record
		known []byte
	}{
		{"miniblock", func() record { return &MiniblockMetadata{} }, []byte{0x18, 17}},
		{"epoch", func() record { return &EpochByHash{} }, []byte{0x08, 7}},
		{"nested", func() record { return &ScResultsHashesAndEpoch{} }, []byte{0x08, 2, 0x12, 1, 'a'}},
		{"results", func() record { return &ResultsHashesByTxHash{} }, []byte{0x0a, 1, 'q'}},
	} {
		for _, ext := range extensions {
			t.Run(tc.name+"/"+ext.name, func(t *testing.T) {
				decoded := tc.make()
				wire := append(append([]byte{}, tc.known...), ext.wire...)
				require.NoError(t, decoded.Unmarshal(wire))
				got, err := decoded.Marshal()
				require.NoError(t, err)
				require.Equal(t, tc.known, got)
			})
		}
	}
}

func TestQualSP218Z2OrdinaryHistoryReportExplicitEmptyLabels(t *testing.T) {
	var metadata MiniblockMetadata
	require.NoError(t, metadata.Unmarshal([]byte{0x2a, 0, 0x32, 0, 0x3a, 0, 0x5a, 0, 0x62, 0}))
	for _, label := range [][]byte{metadata.GetHeaderHash(), metadata.GetMiniblockHash(), metadata.GetDeprecatedStatus(), metadata.GetNotarizedAtSourceInMetaHash(), metadata.GetNotarizedAtDestinationInMetaHash()} {
		require.NotNil(t, label)
		require.Empty(t, label)
	}
	got, err := metadata.Marshal()
	require.NoError(t, err)
	require.Empty(t, got)

	var report ResultsHashesByTxHash
	require.NoError(t, report.Unmarshal([]byte{0x0a, 0}))
	require.NotNil(t, report.GetReceiptsHash())
	require.Empty(t, report.GetReceiptsHash())
	got, err = report.Marshal()
	require.NoError(t, err)
	require.Empty(t, got)

	var nested ScResultsHashesAndEpoch
	require.NoError(t, nested.Unmarshal([]byte{0x12, 0}))
	require.Len(t, nested.GetScResultsHashes(), 1)
	require.Empty(t, nested.GetScResultsHashes()[0])
	got, err = nested.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x12, 0}, got)
}

package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Check the generated scalar representation helpers directly with detached values.
// These checks do not call a message consumer or execute a token operation.
func TestQualSP218Z2HistoryGeneratedScalarDisplay(t *testing.T) {
	for _, tc := range []struct {
		name        string
		goString    func(interface{}, string) string
		valueString func(interface{}) string
		signedSize  func(uint64) int
	}{
		{"EpochByHash", valueToGoStringEpochByHash, valueToStringEpochByHash, sozEpochByHash},
		{"MiniblockMetadata", valueToGoStringMiniblockMetadata, valueToStringMiniblockMetadata, sozMiniblockMetadata},
		{"ResultsHashesByTxHash", valueToGoStringResultsHashesByTxHash, valueToStringResultsHashesByTxHash, sozResultsHashesByTxHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var absent *int64
			require.Equal(t, "nil", tc.goString(absent, "int64"))
			require.Equal(t, "nil", tc.valueString(absent))
			zero, value := int64(0), int64(42)
			require.Equal(t, "func(v int64) *int64 { return &v } ( 0 )", tc.goString(&zero, "int64"))
			require.Equal(t, "*0", tc.valueString(&zero))
			require.Equal(t, "func(v int64) *int64 { return &v } ( 42 )", tc.goString(&value, "int64"))
			require.Equal(t, "*42", tc.valueString(&value))
			// Zigzag sizes at adjacent ordinary signed scalar boundaries.
			for _, size := range []struct {
				v    int64
				want int
			}{{0, 1}, {63, 1}, {64, 2}, {-64, 1}, {-65, 2}, {8191, 2}, {8192, 3}} {
				require.Equal(t, size.want, tc.signedSize(uint64(size.v)))
			}
		})
	}
}

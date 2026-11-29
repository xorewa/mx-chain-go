package systemSmartContracts

import (
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/require"
)

// Exercise the generated public protobuf message interface with only local
// report labels and scalar DTO values. No account or contract is involved.
func TestQualSP218Z2OrdinaryESDTMessageMerge(t *testing.T) {
	type message interface {
		proto.Message
		XXX_Merge(proto.Message)
		XXX_DiscardUnknown()
		Equal(interface{}) bool
	}
	for _, tc := range []struct {
		name                          string
		destination, source, expected message
	}{
		{"v1", &ESDTDataV1{TokenName: []byte("Iris")}, &ESDTDataV1{TickerName: []byte("IRS")}, &ESDTDataV1{TokenName: []byte("Iris"), TickerName: []byte("IRS")}},
		{"v2", &ESDTDataV2{TokenName: []byte("Iris")}, &ESDTDataV2{TickerName: []byte("IRS")}, &ESDTDataV2{TokenName: []byte("Iris"), TickerName: []byte("IRS")}},
		{"config", &ESDTConfig{MinTokenNameLength: 3}, &ESDTConfig{MaxTokenNameLength: 20}, &ESDTConfig{MinTokenNameLength: 3, MaxTokenNameLength: 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.destination.XXX_Merge(tc.source)
			require.True(t, tc.expected.Equal(tc.destination))
			tc.destination.XXX_DiscardUnknown()
			require.True(t, tc.expected.Equal(tc.destination))
		})
	}
}

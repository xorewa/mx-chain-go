package esdtSupply

import (
	"math/big"
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/require"
)

// The detached ordinary supply report must retain the same public protobuf
// representation when a caller uses the standard message interface.
func TestQualSP218Z2OrdinarySupplyProtobufInterface(t *testing.T) {
	report := &SupplyESDT{
		Supply: big.NewInt(90), Burned: big.NewInt(30), Minted: big.NewInt(120),
	}
	want := []byte{0x0a, 2, 0, 90, 0x12, 2, 0, 30, 0x1a, 2, 0, 120}
	var message proto.Message = report
	require.Equal(t, "proto.SupplyESDT", proto.MessageName(message))
	require.Equal(t, len(want), proto.Size(message))
	wire, err := proto.Marshal(message)
	require.NoError(t, err)
	require.Equal(t, want, wire)

	// A caller may reuse a local report DTO; absent optional fields retain
	// the protobuf default instead of retaining an earlier display value.
	decoded := &SupplyESDT{
		Supply: big.NewInt(1), Burned: big.NewInt(2), Minted: big.NewInt(3), RecomputedSupply: true,
	}
	require.NoError(t, proto.Unmarshal(want, decoded))
	require.Equal(t, report, decoded)
	require.Equal(t, big.NewInt(90), decoded.GetSupply())
	require.Equal(t, big.NewInt(30), decoded.GetBurned())
	require.Equal(t, big.NewInt(120), decoded.GetMinted())
	require.False(t, decoded.GetRecomputedSupply())

	descriptor, indices := report.Descriptor()
	require.Equal(t, []int{0}, indices)
	require.NotEmpty(t, descriptor)
	require.Equal(t, proto.FileDescriptor("supplyESDT.proto"), descriptor)
}

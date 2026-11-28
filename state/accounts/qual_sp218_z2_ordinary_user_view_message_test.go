package accounts

import (
	"math/big"
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/require"
)

// Use the standard protobuf message interface on a detached report DTO,
// rather than constructing an account, accessing storage, or changing state.
func TestQualSP218Z2OrdinaryUserViewMessage(t *testing.T) {
	report := &UserAccountData{
		Nonce: 5, Balance: big.NewInt(15), DeveloperReward: big.NewInt(3), UserName: []byte("view"),
	}
	want := []byte{0x08, 5, 0x12, 2, 0, 15, 0x32, 2, 0, 3, 0x42, 4, 'v', 'i', 'e', 'w'}
	var message proto.Message = report
	require.Equal(t, "proto.UserAccountData", proto.MessageName(message))
	require.Equal(t, len(want), proto.Size(message))
	raw, err := proto.Marshal(message)
	require.NoError(t, err)
	require.Equal(t, want, raw)

	var decoded UserAccountData
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	require.Equal(t, report, &decoded)
	desc, indices := report.Descriptor()
	require.Equal(t, []int{0}, indices)
	require.Equal(t, proto.FileDescriptor("userAccountData.proto"), desc)
}

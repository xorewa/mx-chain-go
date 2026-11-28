package accounts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The nonce is an ordinary reporting scalar in a detached DTO, not an account
// update or a transaction input. Verify multi-byte protobuf representation.
func TestQualSP218Z2OrdinaryUserViewWideNonce(t *testing.T) {
	report := &UserAccountData{
		Nonce: 300, Balance: big.NewInt(256), DeveloperReward: big.NewInt(7),
		UserName: []byte("view"),
	}
	want := []byte{0x08, 0xac, 0x02, 0x12, 3, 0, 1, 0, 0x32, 2, 0, 7, 0x42, 4, 'v', 'i', 'e', 'w'}
	data, err := report.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, data)
	require.Equal(t, len(want), report.Size())

	var decoded UserAccountData
	require.NoError(t, decoded.Unmarshal(data))
	require.EqualValues(t, 300, decoded.GetNonce())
	require.Equal(t, big.NewInt(256), decoded.GetBalance())
	require.Equal(t, big.NewInt(7), decoded.GetDeveloperReward())
	require.Equal(t, []byte("view"), decoded.GetUserName())
}

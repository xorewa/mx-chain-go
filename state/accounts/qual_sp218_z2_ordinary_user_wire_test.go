package accounts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Check only the generated in-memory representation of ordinary account
// report fields. No account object, database or transaction is constructed.
func TestQualSP218Z2OrdinaryUserViewWireDTO(t *testing.T) {
	report := &UserAccountData{
		Nonce:           7,
		Balance:         big.NewInt(75),
		DeveloperReward: big.NewInt(25),
		UserName:        []byte("toy"),
	}
	want := []byte{0x08, 7, 0x12, 2, 0, 75, 0x32, 2, 0, 25, 0x42, 3, 't', 'o', 'y'}
	wire, err := report.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, wire)
	require.Equal(t, len(want), report.Size())

	buffer := make([]byte, len(want))
	n, err := report.MarshalTo(buffer)
	require.NoError(t, err)
	require.Equal(t, len(want), n)
	require.Equal(t, want, buffer)

	var decoded UserAccountData
	require.NoError(t, decoded.Unmarshal(wire))
	require.EqualValues(t, 7, decoded.GetNonce())
	require.Equal(t, "75", decoded.GetBalance().String())
	require.Equal(t, "25", decoded.GetDeveloperReward().String())
	require.Equal(t, []byte("toy"), decoded.GetUserName())
	require.True(t, report.Equal(&decoded))
	require.True(t, report.Equal(decoded))
	reencoded, err := decoded.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, reencoded)
}

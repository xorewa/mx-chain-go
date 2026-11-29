package accounts

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// This is an ordinary detached user-data representation, not a UserAccount,
// state access, address, code or configuration. The named byte fields are
// invented short labels, not operational identifiers or metadata settings.
func TestQualSP218Z2OrdinaryUserRecordCompleteWire(t *testing.T) {
	input := &UserAccountData{
		Nonce: 7, Balance: big.NewInt(75), CodeHash: []byte("c"),
		RootHash: []byte("r"), Address: []byte("a"), DeveloperReward: big.NewInt(25),
		OwnerAddress: []byte("o"), UserName: []byte("u"), CodeMetadata: []byte("m"),
	}
	want := []byte{
		0x08, 7, 0x12, 2, 0, 75, 0x1a, 1, 'c', 0x22, 1, 'r', 0x2a, 1, 'a',
		0x32, 2, 0, 25, 0x3a, 1, 'o', 0x42, 1, 'u', 0x4a, 1, 'm',
	}
	require.Equal(t, len(want), input.Size())
	raw, err := input.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, raw)

	var decoded UserAccountData
	require.NoError(t, decoded.Unmarshal(raw))
	require.True(t, input.Equal(&decoded))
	require.Equal(t, []byte("c"), decoded.GetCodeHash())
	require.Equal(t, []byte("r"), decoded.GetRootHash())
	require.Equal(t, []byte("a"), decoded.GetAddress())
	require.Equal(t, []byte("o"), decoded.GetOwnerAddress())
	require.Equal(t, []byte("m"), decoded.GetCodeMetadata())

	// Unlike the already-covered scalar comparisons, check independent
	// byte-label representation differences, with no actual role or policy.
	for _, name := range []string{"CodeHash", "RootHash", "Address", "OwnerAddress", "CodeMetadata"} {
		t.Run(name, func(t *testing.T) {
			other := *input
			reflect.ValueOf(&other).Elem().FieldByName(name).SetBytes([]byte("other"))
			require.False(t, input.Equal(&other))
			require.False(t, other.Equal(input))
		})
	}
	require.False(t, input.Equal("not a record"))
}

func TestQualSP218Z2OrdinaryUserRecordExplicitEmptyLabels(t *testing.T) {
	var value UserAccountData
	literal := []byte{0x12, 1, 0, 0x1a, 0, 0x22, 0, 0x2a, 0, 0x32, 1, 0, 0x3a, 0, 0x42, 0, 0x4a, 0}
	require.NoError(t, value.Unmarshal(literal))
	for _, label := range [][]byte{value.GetCodeHash(), value.GetRootHash(), value.GetAddress(), value.GetOwnerAddress(), value.GetUserName(), value.GetCodeMetadata()} {
		require.NotNil(t, label)
		require.Empty(t, label)
	}
	raw, err := value.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x12, 1, 0, 0x32, 1, 0}, raw)
}

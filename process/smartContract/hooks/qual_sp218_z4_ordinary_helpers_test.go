package hooks

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryHashVectors(t *testing.T) {
	h := NewVMCryptoHook()
	require.False(t, h.IsInterfaceNil())
	tests := []struct {
		hash func([]byte) ([]byte, error)
		want string
	}{
		{h.Sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{h.Keccak256, "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
		{h.Ripemd160, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
	}
	for _, tt := range tests {
		got, err := tt.hash([]byte("abc"))
		require.NoError(t, err)
		require.Equal(t, tt.want, hex.EncodeToString(got))
	}
}

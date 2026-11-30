package alteredaccounts

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/stretchr/testify/require"
)

// Measure the ordinary source metadata representation before display conversion.
// This is a detached DTO, not a persisted record or any token operation.
func TestQualSP240OrdinarySourceMetadataSize(t *testing.T) {
	const suffix = "12014d1a0361626320ac022a0210203201613201623a03010203"
	cases := []struct {
		nonce  uint64
		prefix string
		size   int
	}{
		{127, "087f", 28},
		{128, "088001", 29},
		{255, "08ff01", 29},
		{256, "088002", 29},
		{65535, "08ffff03", 30},
		{65536, "08808004", 30},
	}
	for _, tc := range cases {
		t.Run(tc.prefix, func(t *testing.T) {
			data := &esdt.MetaData{
				Nonce: tc.nonce, Name: []byte("M"), Creator: []byte("abc"), Royalties: 300,
				Hash: []byte{0x10, 0x20}, URIs: [][]byte{[]byte("a"), []byte("b")},
				Attributes: []byte{1, 2, 3},
			}
			want, err := hex.DecodeString(tc.prefix + suffix)
			require.NoError(t, err)
			require.Len(t, want, tc.size)
			wire, err := data.Marshal()
			require.NoError(t, err)
			require.Equal(t, want, wire)
			require.Equal(t, tc.size, data.Size())
			var decoded esdt.MetaData
			require.NoError(t, decoded.Unmarshal(want))
			require.Equal(t, data, &decoded)
		})
	}
}

package smartContract

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryArgumentRoundTrip(t *testing.T) {
	p := NewArgumentParser()
	require.False(t, p.IsInterfaceNil())
	fn, args, err := p.ParseCallData("sample@616263@0102")
	require.NoError(t, err)
	require.Equal(t, "sample", fn)
	require.Equal(t, [][]byte{[]byte("abc"), {1, 2}}, args)
	raw, err := p.ParseArguments("616263@0102")
	require.NoError(t, err)
	// ParseArguments retains the first token as a literal; later tokens are hex-decoded.
	require.Equal(t, [][]byte{[]byte("616263"), {1, 2}}, raw)
	updates := []*vmcommon.StorageUpdate{{Offset: []byte("key"), Data: []byte("value")}}
	encoded := p.CreateDataFromStorageUpdate(updates)
	require.NotEmpty(t, encoded)
	decoded, err := p.GetStorageUpdates(encoded)
	require.NoError(t, err)
	require.Len(t, decoded, 1)
	require.Equal(t, updates[0].Offset, decoded[0].Offset)
	require.Equal(t, updates[0].Data, decoded[0].Data)
}

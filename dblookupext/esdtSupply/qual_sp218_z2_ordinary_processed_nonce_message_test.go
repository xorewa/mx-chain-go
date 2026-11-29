package esdtSupply

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Generated scalar report message in isolation, not a checkpoint or block
// processing event. No processor, storage or chain is accessed.
func TestQualSP218Z2OrdinaryProcessedNonceMessage(t *testing.T) {
	input := &ProcessedBlockNonce{Nonce: 300}
	want := []byte{0x08, 0xac, 2}
	descriptor, index := input.Descriptor()
	require.NotEmpty(t, descriptor)
	require.Equal(t, []int{0}, index)
	require.Equal(t, len(want), input.XXX_Size())
	var decoded ProcessedBlockNonce
	require.NoError(t, decoded.XXX_Unmarshal(want))
	require.True(t, input.Equal(&decoded))
	require.True(t, input.Equal(decoded))
	require.False(t, input.Equal(&ProcessedBlockNonce{Nonce: 301}))
	require.False(t, input.Equal("not a nonce record"))
	for _, deterministic := range []bool{false, true} {
		raw, err := decoded.XXX_Marshal(make([]byte, len(want)), deterministic)
		require.NoError(t, err)
		require.Equal(t, want, raw)
	}
	var other ProcessedBlockNonce
	other.XXX_Merge(&decoded)
	other.XXX_DiscardUnknown()
	require.True(t, input.Equal(&other))
	var absent *ProcessedBlockNonce
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*ProcessedBlockNonce)(nil)))
	require.False(t, absent.Equal(input))
	require.False(t, input.Equal(absent))
	other.Reset()
	require.Zero(t, other.GetNonce())
}

func TestQualSP218Z2OrdinaryProcessedNonceForwardWire(t *testing.T) {
	base := []byte{0x08, 37}
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"integer", []byte{0xa0, 6, 0x96, 1}},
		{"fixed64", []byte{0xa9, 6, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"text", []byte{0xb2, 6, 2, 'o', 'k'}},
		{"fixed32", []byte{0xbd, 6, 1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var value ProcessedBlockNonce
			require.NoError(t, value.Unmarshal(append(append([]byte{}, base...), tc.wire...)))
			require.Equal(t, uint64(37), value.GetNonce())
			raw, err := value.Marshal()
			require.NoError(t, err)
			require.Equal(t, base, raw)
		})
	}
}

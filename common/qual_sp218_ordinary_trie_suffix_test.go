package common

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryTrieValueSuffix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		value  []byte
		suffix int
		want   []byte
	}{
		{"plain value", []byte("balance"), 0, []byte("balance")},
		{"stored value and suffix", []byte("balance:key"), 4, []byte("balance")},
		{"empty value with suffix", []byte(":key"), 4, []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TrimSuffixFromValue(tc.value, tc.suffix)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	t.Run("incomplete stored value", func(t *testing.T) {
		got, err := TrimSuffixFromValue([]byte("key"), 4)
		require.ErrorIs(t, err, core.ErrSuffixNotPresentOrInIncorrectPosition)
		require.Nil(t, got)
	})
}

package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The experimental supply codec can be read and compared without admitting a
// certificate or canonical result. Repeated serialization of its existing
// fixture is deterministic and must not modify the native account store or
// the caller's accounting amount. This does not create or verify evidence.
func TestQualF3SP278DetachedSupplyContractEncoding(t *testing.T) {
	store, codec := qualRemainingCodec(t)
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	binding := qualSP278Binding(1)

	first, err := binding.encode(codec)
	require.NoError(t, err)
	second, err := binding.encode(codec)
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.NotEmpty(t, first)
	before := bytes.Clone(first)

	// The detached serializer's result must be independent of a second
	// returned buffer and the caller's mutable DTO.
	second[0] ^= 1
	require.Equal(t, before, first)
	savedToken := bytes.Clone(binding.Token)
	binding.Token[0] ^= 1
	require.Equal(t, before, first)
	binding.Token = savedToken
	again, err := binding.encode(codec)
	require.NoError(t, err)
	require.Equal(t, before, again)

	amount := new(big.Int).Lsh(big.NewInt(1), 80)
	amount.Add(amount, big.NewInt(31))
	amountBefore := new(big.Int).Set(amount)
	// Digest of an inert fixture label only, not an authoritative state hash.
	labelHash := codec.hasher.Compute("detached fixture label")
	key, value, err := supplyEvidenceItem(codec, again, amount, labelHash)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	require.NotEmpty(t, value)
	key2, value2, err := supplyEvidenceItem(codec, again, amount, labelHash)
	require.NoError(t, err)
	require.Equal(t, key, key2)
	require.Equal(t, value, value2)
	require.Equal(t, amountBefore, amount)
	value2[0] ^= 1
	require.NotEqual(t, value2, value)
	require.Equal(t, before, again)
	actual, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, actual)
	require.Equal(t, journal, store.JournalLen())
}

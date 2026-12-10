package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Detached experimental encoding only. The expected records and items below
// were independently derived from the published experimental fixture layout,
// using fixed-width big-endian integers, repeated bytes field framing and
// BLAKE2b-256. No record is installed or presented as authoritative evidence.
func TestQualF1Pkg782ExactBoundaryFixtureBytes(t *testing.T) {
	fixtures, _, _ := qualSP278Load(t)
	f := fixtures.Supply
	h := func(s string) []byte { return qualSP278Hex(t, s) }
	store, codec := qualRemainingCodec(t)
	leaves, err := newRootLeafRecords(codec, 32)
	require.NoError(t, err)
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	binding := SupplyEvidenceBinding{Token: h(f.Token), CEBEpoch: f.CEBEpoch, CEBHash: h(f.CEBHash),
		Action: h(f.Action), Closure: f.Closure, OriginShard: f.OriginShard}
	wire, err := binding.encode(codec)
	require.NoError(t, err)
	require.Equal(t, h(f.Binding), wire)
	for _, row := range []struct {
		amount, record, value string
	}{
		{"0",
			"0a04000000010a0b464958542d3061316232630a04000000000a2033333333333333333333333333333333333333333333333333333333333333330a04000000010a000a000a000a08000000000000000c",
			"0a207ca1b04433550b3f443b7cd3068e4d1e31df9e81610cf84716ed24e4604114360a000a20a7efc2c455c6b43e278ff9e7fa4427885113c5cfd4561c2d13e89810421967c6"},
		{"1208925819614629174706207",
			"0a04000000010a0b464958542d3061316232630a04000000000a2033333333333333333333333333333333333333333333333333333333333333330a04000000010a0b010000000000000000001f0a0b010000000000000000001f0a000a08000000000000000c",
			"0a207ca1b04433550b3f443b7cd3068e4d1e31df9e81610cf84716ed24e4604114360a0b010000000000000000001f0a20a6c1dd9ed2688dd887c860b14defab6cd5b85bf4daba90f21c77a5a0195545ee"},
	} {
		t.Run(row.amount, func(t *testing.T) {
			amount, ok := new(big.Int).SetString(row.amount, 10)
			require.True(t, ok)
			rec, err := leaves.encodeSupplyRecord(&initializedSupplyState{
				token: h(f.Token), family: core.ESDTType(f.Family), origin: h(f.Origin), originShard: f.OriginShard,
				accounting: &supplyAccounting{cumulativeIssued: amount, liveSupply: new(big.Int).Set(amount), nextSupplyNonce: f.NextNonce},
			})
			require.NoError(t, err)
			require.Equal(t, h(row.record), rec)
			key, value, err := supplyEvidenceItem(codec, wire, amount, codec.hasher.Compute(string(rec)))
			require.NoError(t, err)
			require.Equal(t, h(f.Key), key)
			require.Equal(t, h(row.value), value)
			require.Equal(t, row.amount, amount.String())
		})
	}
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}

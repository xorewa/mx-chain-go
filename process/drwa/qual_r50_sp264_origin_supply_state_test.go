package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Actual protected store, closure item and canonical result reader, with
// test-scoped canonical finality. These are separate readback observations,
// not a terminal seal or a native burn transaction.
func TestQualR50SP264OriginSupplyStateReadback(t *testing.T) {
	for _, live := range []int64{0, 70} {
		origin := qualSP278OriginNew(t, 1)
		raw := origin.supply(t, qualSP278Token, 1, 100, live)
		b := qualSP278Binding(1)
		require.NoError(t, origin.writer.Attest(b))
		origin.settle(t, 11)
		meta := qualSP278MetaNew(t)
		meta.enter(origin)
		evidence := origin.evidence(t, b)
		addr := bytes.Repeat([]byte{0x33}, 32)
		root, journal := qualSP224State(t, meta.store)
		got, err := meta.verifier.readVerifiedOriginSupplyState(origin.leaves, b, addr, core.Fungible, evidence, raw)
		require.NoError(t, err)
		require.Equal(t, b, got.binding)
		require.Equal(t, addr, got.origin)
		require.Equal(t, big.NewInt(100), got.cumulativeIssued)
		require.Equal(t, big.NewInt(live), got.liveSupply)
		require.Equal(t, uint64(12), got.nextSupplyNonce)
		require.Equal(t, core.Fungible, got.family)
		require.Equal(t, origin.codec.hasher.Compute(string(raw)), got.hash)
		require.Empty(t, got.nonceRoot)
		// No supplied record/dependency = no authoritative quantity.
		for _, unavailable := range []struct {
			roots         *rootLeafRecords
			evidence, raw []byte
			origin        []byte
		}{
			{nil, evidence, raw, addr},
			{origin.leaves, evidence, nil, addr},
			{origin.leaves, nil, raw, addr},
			{origin.leaves, evidence, raw, nil},
		} {
			got, err = meta.verifier.readVerifiedOriginSupplyState(unavailable.roots, b, unavailable.origin, core.Fungible, unavailable.evidence, unavailable.raw)
			require.Error(t, err)
			require.Equal(t, verifiedOriginSupplyState{}, got)
		}
		after, afterJournal := qualSP224State(t, meta.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
}

// All nonce families use the same origin item and actual native proof reader.
// The expected retained native nonce-root and quantities are independent
// fixture inputs. This checks the record readback, not the nonce trie contents
// or an admitted positive regulated operation.
func TestQualR50SP264OriginNonceFamilySupplyReadback(t *testing.T) {
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			origin := qualSP278OriginNew(t, 1)
			b := qualSP278Binding(1)
			addr := bytes.Repeat([]byte{0x33}, 32)
			expected := origin.codec.hasher.Compute("TEST ONLY retained nonce-family root " + family.String())
			raw, e := origin.leaves.encodeSupplyRecord(&initializedSupplyState{token: b.Token, family: family, origin: addr,
				originShard: 1, nonceRoot: expected, accounting: &supplyAccounting{cumulativeIssued: big.NewInt(100), liveSupply: big.NewInt(7), nextSupplyNonce: 12}})
			require.NoError(t, e)
			key, e := origin.leaves.outerKey(supplyStatePrefix, b.Token)
			require.NoError(t, e)
			qualSP278Put(t, origin.f.s, key, raw)
			require.NoError(t, origin.writer.Attest(b))
			origin.settle(t, 11)
			meta := qualSP278MetaNew(t)
			meta.enter(origin)
			got, e := meta.verifier.readVerifiedOriginSupplyState(origin.leaves, b, addr, family, origin.evidence(t, b), raw)
			require.NoError(t, e)
			require.Equal(t, b, got.binding)
			require.Equal(t, expected, got.nonceRoot)
			require.Equal(t, family, got.family)
			require.Equal(t, addr, got.origin)
			require.Equal(t, uint64(12), got.nextSupplyNonce)
			require.Equal(t, big.NewInt(100), got.cumulativeIssued)
			require.Equal(t, big.NewInt(7), got.liveSupply)
			require.Equal(t, origin.codec.hasher.Compute(string(raw)), got.hash)
		})
	}
}

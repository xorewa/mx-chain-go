package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Test-scoped observation supplier; this is arithmetic only, not an OPEN
// authorization, transaction or settlement receipt. Independent literal
// amounts exercise the two existing projections together over one bookkeeping
// sequence rather than deriving one expected result from the other.
func TestQualR50LayerSP248SupplyAndExposureSequence(t *testing.T) {
	n := func(s string) *big.Int {
		v, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok)
		return v
	}
	start := &supplyAccounting{n("90071992547409930"), n("90071992547409920"), 7}
	cap := n("90071992547410000")
	amount := n("12")
	minted, err := start.projectClassified(supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 7, amount, cap, 16)
	require.NoError(t, err)
	require.Equal(t, "90071992547409942", minted.cumulativeIssued.String())
	require.Equal(t, "90071992547409932", minted.liveSupply.String())
	require.Equal(t, uint64(8), minted.nextSupplyNonce)

	// Collection and later method-final fulfilment are independent supplier
	// observations. Reclassification of the claim does not change stock.
	for _, row := range []struct{ unfulfilled, fulfilled string }{
		{"12", "0"}, {"5", "7"}, {"0", "12"},
	} {
		exposure, err := measureOpenRedemptionExposure(n("20"), n(row.unfulfilled), n(row.fulfilled), n("3"), 16)
		require.NoError(t, err)
		require.Equal(t, "12", exposure.controlledRequired.String())
		require.Equal(t, "17", exposure.settledAvailable.String())
		require.Equal(t, "0", exposure.shortfall.String())
		require.Equal(t, "90071992547409932", minted.liveSupply.String())
	}
	burned, err := minted.projectClassified(supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 8, amount, cap, 16)
	require.NoError(t, err)
	require.Equal(t, "90071992547409942", burned.cumulativeIssued.String())
	require.Equal(t, "90071992547409920", burned.liveSupply.String())
	require.Equal(t, uint64(9), burned.nextSupplyNonce)
	exposure, err := measureOpenRedemptionExposure(n("8"), n("0"), n("0"), n("3"), 16)
	require.NoError(t, err)
	require.Equal(t, "0", exposure.controlledRequired.String())
	require.Equal(t, "5", exposure.settledAvailable.String())
	require.Equal(t, "0", exposure.shortfall.String())
	require.Equal(t, "90071992547409920", start.liveSupply.String())
	require.Equal(t, "12", amount.String())
}

// Use the retained independently generated experimental bytes as a test-only
// supplier to the detached serializer. No authority, origin writer, proof,
// native account record or cap-check admission is supplied by this test.
func TestQualR50LayerSP278DetachedExpectedBytes(t *testing.T) {
	fixtures, _, _ := qualSP278Load(t)
	x := fixtures.Supply
	h := func(s string) []byte { return qualSP278Hex(t, s) }
	store, codec := qualRemainingCodec(t)
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	binding := SupplyEvidenceBinding{Token: h(x.Token), CEBEpoch: x.CEBEpoch, CEBHash: h(x.CEBHash), Action: h(x.Action), Closure: x.Closure, OriginShard: x.OriginShard}
	wire, err := binding.encode(codec)
	require.NoError(t, err)
	require.Equal(t, h(x.Binding), wire)
	key, value, err := supplyEvidenceItem(codec, wire, new(big.Int).SetUint64(x.Cumulative), codec.hasher.Compute(string(h(x.Record))))
	require.NoError(t, err)
	require.Equal(t, h(x.Key), key)
	require.Equal(t, h(x.Value), value)

	// A missing DTO field or accounting quantity is an incomplete
	// serialization request, not an origin state or evidence attempt.
	incomplete := binding
	incomplete.Token = nil
	_, err = incomplete.encode(codec)
	require.ErrorIs(t, err, errSupplyEvidence)
	_, _, err = supplyEvidenceItem(codec, wire, nil, codec.hasher.Compute(string(h(x.Record))))
	require.ErrorIs(t, err, errSupplyEvidence)

	// Ordinary serialization resource bounds: the fixture fits the exact
	// serialized lengths; a smaller output budget reports an error.
	bound := *codec
	bound.maxBytes = len(wire)
	encoded, err := binding.encode(&bound)
	require.NoError(t, err)
	require.Equal(t, wire, encoded)
	bound.maxBytes = len(wire) - 1
	_, err = binding.encode(&bound)
	require.ErrorIs(t, err, errSupplyEvidence)
	bound.maxBytes = len(value)
	k, v, err := supplyEvidenceItem(&bound, wire, new(big.Int).SetUint64(x.Cumulative), codec.hasher.Compute(string(h(x.Record))))
	require.NoError(t, err)
	require.Equal(t, key, k)
	require.Equal(t, value, v)
	bound.maxBytes = len(value) - 1
	_, _, err = supplyEvidenceItem(&bound, wire, new(big.Int).SetUint64(x.Cumulative), codec.hasher.Compute(string(h(x.Record))))
	require.ErrorIs(t, err, errSupplyEvidence)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}

// Read independently expected bodies and digests without signature
// verification, authorization or an admitted authority/source. This is the
// portable certificate codec side of the experimental fixture contract.
func TestQualR50LayerSP278DetachedCertificateReadback(t *testing.T) {
	fixtures, _, _ := qualSP278Load(t)
	_, codec := qualRemainingCodec(t)
	h := func(s string) []byte { return qualSP278Hex(t, s) }
	for _, row := range []struct {
		name, raw, digest, network, scope string
		notBefore, until                  uint64
	}{
		{"scoped", fixtures.Scoped.ExpectedBody, fixtures.Scoped.ExpectedDigest, fixtures.Scoped.Network, fixtures.Scoped.Scope, fixtures.Scoped.NotBefore, fixtures.Scoped.Until},
		{"transfer", fixtures.Transfer.ExpectedBody, fixtures.Transfer.ExpectedDigest, fixtures.Transfer.Network, fixtures.Transfer.Scope, fixtures.Transfer.NotBefore, fixtures.Transfer.Until},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw := h(row.raw)
			body, err := decodeCertificateBody(codec, raw)
			require.NoError(t, err)
			require.Equal(t, h(row.network), body.network)
			require.Equal(t, h(row.scope), body.scope)
			require.Equal(t, h(fixtures.Set.ID), body.setID)
			require.Equal(t, h(fixtures.Set.Hash), body.setHash)
			require.Equal(t, fixtures.Set.Version, body.setVersion)
			require.Equal(t, HeaderMilliseconds(row.notBefore), body.notBefore)
			require.Equal(t, HeaderMilliseconds(row.until), body.until)
			encoded, err := encodeCertificateBody(codec, body)
			require.NoError(t, err)
			require.Equal(t, raw, encoded)
			digest, err := certificateDigest(codec, raw)
			require.NoError(t, err)
			require.Equal(t, h(row.digest), digest)
		})
	}
}

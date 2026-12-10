package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The existing SP2-78 real origin store/result reader fixture supplies the
// authoritative item. Finality premises remain labelled test-scoped; no
// production positive admission, cap change or authority is established.
func TestQualR50SP264SupplyReadback(t *testing.T) {
	origin := qualSP278OriginNew(t, 1)
	raw := origin.supply(t, qualSP278Token, 1, 100, 70)
	binding := qualSP278Binding(1)
	require.NoError(t, origin.writer.Attest(binding))
	origin.settle(t, 11)
	meta := qualSP278MetaNew(t)
	meta.enter(origin)
	evidence := origin.evidence(t, binding)
	root, journal := qualSP224State(t, meta.store)
	want := VerifiedSupplyEvidence{CumulativeIssued: big.NewInt(100), SupplyStateHash: origin.codec.hasher.Compute(string(raw))}
	for _, cap := range []*big.Int{nil, big.NewInt(100), big.NewInt(101)} {
		got, err := meta.verifier.ValidateCapEvidence(binding, cap, evidence)
		require.NoError(t, err)
		require.Equal(t, want, got)
		// A reader cannot change the retained value through returned aliases.
		got.CumulativeIssued.SetInt64(0)
		got.SupplyStateHash[0] ^= 1
	}
	got, err := meta.verifier.ReadVerifiedSupplyEvidence(binding, evidence)
	require.NoError(t, err)
	require.Equal(t, want, got)
	amount, err := meta.verifier.CumulativeIssued(binding, evidence)
	require.NoError(t, err)
	require.Equal(t, want.CumulativeIssued, amount)
	amount, err = meta.verifier.ValidateCap(binding, nil, evidence)
	require.NoError(t, err)
	require.Equal(t, want.CumulativeIssued, amount)
	for _, cap := range []*big.Int{big.NewInt(-1), big.NewInt(70), big.NewInt(99)} {
		got, err := meta.verifier.ValidateCapEvidence(binding, cap, evidence)
		require.ErrorIs(t, err, errSupplyEvidence)
		require.Equal(t, VerifiedSupplyEvidence{}, got)
	}
	// Unavailable dependencies and evidence must not fall back to a zero.
	var unavailable *SupplyEvidenceVerifier
	got, err = unavailable.ReadVerifiedSupplyEvidence(binding, evidence)
	require.ErrorIs(t, err, errSupplyEvidence)
	require.Equal(t, VerifiedSupplyEvidence{}, got)
	got, err = meta.verifier.ValidateCapEvidence(binding, nil, nil)
	require.Error(t, err)
	require.Equal(t, VerifiedSupplyEvidence{}, got)
	empty := SupplyEvidenceBinding{}
	got, err = meta.verifier.ReadVerifiedSupplyEvidence(empty, evidence)
	require.Error(t, err)
	require.Equal(t, VerifiedSupplyEvidence{}, got)
	meta.block.hash = nil
	got, err = meta.verifier.ReadVerifiedSupplyEvidence(binding, evidence)
	require.Error(t, err)
	require.Equal(t, VerifiedSupplyEvidence{}, got)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Pure canonical-data decoder, not a proof producer or an ingress.
func TestQualR50SP264SupplyReadbackData(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	identity := codec.hasher.Compute("fixture binding")
	hash := codec.hasher.Compute("fixture state bytes")
	for _, value := range []int64{0, 65537} {
		quantity := big.NewInt(value)
		item, err := codec.frameBatch(true, identity, quantity.Bytes(), hash)
		require.NoError(t, err)
		got, err := decodeVerifiedSupplyEvidence(codec, identity, item)
		require.NoError(t, err)
		require.Equal(t, VerifiedSupplyEvidence{CumulativeIssued: quantity, SupplyStateHash: hash}, got)
	}
	for _, fields := range [][][]byte{
		nil,
		{identity, []byte{0}, hash},
		{identity, []byte{1}, nil},
		{nil, []byte{1}, hash},
	} {
		item, err := codec.frameBatch(true, fields...)
		if err != nil {
			item = nil
		}
		got, err := decodeVerifiedSupplyEvidence(codec, identity, item)
		require.ErrorIs(t, err, errSupplyEvidence)
		require.Equal(t, VerifiedSupplyEvidence{}, got)
	}
}

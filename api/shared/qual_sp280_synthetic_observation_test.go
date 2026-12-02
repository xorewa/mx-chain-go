package shared

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func syntheticSP280Fixture(kind ObservationKind, state ObservationState) (SyntheticObservationContext, PublicObservation) {
	hash := ObservationHash(strings.Repeat("a", 64))
	result := ObservationHash(strings.Repeat("b", 64))
	block := ObservationHash(strings.Repeat("c", 64))
	mb := ObservationHash(strings.Repeat("d", 64))
	shard := uint32(1)
	nonce := ObservationUInt64("42")
	subject := PublicObservationSubject{
		TransactionHash: &hash, OriginalTransactionHash: &hash,
		EffectRef:  observationTestPtr(ObservationOpaqueRef("synthetic-effect")),
		ContextRef: observationTestPtr(ObservationOpaqueRef("synthetic-context")),
	}
	provenance := PublicObservationProvenance{
		ProducerID:          observationTestPtr(ObservationPublicLabel("fixture-producer")),
		ProducerVersion:     observationTestPtr(ObservationPublicLabel("1")),
		ProducerCommitID:    observationTestPtr(ObservationPublicLabel("fixture-commit")),
		BasisRef:            observationTestPtr(ObservationOpaqueRef("fixture-basis")),
		ExecutionObjectHash: &result, ExecutionShard: &shard,
		AsOfBlockHash: &block, AsOfBlockNonce: &nonce, AsOfBlockRound: &nonce, AsOfShard: &shard,
	}
	membership := &PublicObservationFinalityBasis{
		MembershipKind: "BLOCK_MINIBLOCK_TRANSACTION", BlockHash: &block,
		BlockNonce: &nonce, BlockRound: &nonce, BlockShard: &shard, MiniblockHash: &mb, SubjectResultHash: &result,
	}
	value := PublicObservationValue{TokenID: "DEMO-abcdef", QuantityAtomic: "9007199254740993", Unit: "ASSET_ATOMIC"}
	o := PublicObservation{Kind: kind, Availability: ObservationAvailable, State: state, Subject: &subject}
	switch kind {
	case "CANONICAL_FINALITY", "SOURCE_COMPLETION":
		o.FinalityBasis = membership
	case "VALUE_SETTLEMENT":
		o.FinalityBasis, o.Values = membership, []PublicObservationValue{value}
	case "VALUE_RETURN":
		o.OriginalValues = []PublicObservationValue{value}
		if state == "CREDITED" {
			o.FinalityBasis, o.Values = membership, []PublicObservationValue{value}
		}
	case "ECONOMIC_GAS_REFUND":
		o.FinalityBasis = membership
		o.GasRefund = &PublicObservationGasRefund{
			TokenID:      observationTestPtr(ObservationTokenID("EGLD")),
			AmountAtomic: observationTestPtr(ObservationUInt("9007199254740993")), AmountUnit: observationTestPtr(ObservationUnit("ASSET_ATOMIC")),
			GasUnits: observationTestPtr(ObservationUInt("7")), GasUnit: observationTestPtr(ObservationUnit("GAS_UNIT")), PresentationClass: "EXECUTABLE",
		}
	}
	context := SyntheticObservationContext{
		Domain: "synthetic-chain-a", Kind: kind, Subject: subject, Provenance: provenance,
		FinalityBasis: o.FinalityBasis, EarliestUnixMs: 100, LatestUnixMs: 200,
	}
	provenance.ObservedAtMs = observationTestPtr(ObservationUnixMs("150"))
	o.Provenance = &provenance
	return context, o
}

func TestQualSP280SyntheticStatesAndFreshness(t *testing.T) {
	for _, tc := range []struct {
		kind  ObservationKind
		state ObservationState
	}{
		{"SUBMISSION", "ACKNOWLEDGED"}, {"SUBMISSION", "SOURCE_ACCEPTED"},
		{"PROVISIONAL_EXECUTION", "OBSERVED"}, {"CANONICAL_FINALITY", "FINALIZED"},
		{"VALUE_SETTLEMENT", "SETTLED"}, {"VALUE_RETURN", "GENERATED"},
		{"VALUE_RETURN", "IN_TRANSIT"}, {"VALUE_RETURN", "CREDITED"},
		{"ECONOMIC_GAS_REFUND", "REPORTED"}, {"SOURCE_COMPLETION", "COMPLETED"},
	} {
		t.Run(string(tc.kind)+"/"+string(tc.state), func(t *testing.T) {
			scope, observation := syntheticSP280Fixture(tc.kind, tc.state)
			wire, err := ProduceSyntheticObservationV1(scope, observation)
			require.NoError(t, err)
			got, err := DecodeSyntheticObservationV1(scope, wire)
			require.NoError(t, err)
			require.Equal(t, SyntheticObservationV1{SyntheticObservationVersionV1, scope.Domain, observation}, got)
			require.Contains(t, string(wire), `"kind":"`+string(tc.kind)+`"`)
			require.Contains(t, string(wire), `"state":"`+string(tc.state)+`"`)
			for _, foreign := range []func(*SyntheticObservationContext){
				func(s *SyntheticObservationContext) { s.Domain = "foreign" },
				func(s *SyntheticObservationContext) { s.Kind = "PREFLIGHT_ADVISORY" },
				func(s *SyntheticObservationContext) { s.Subject.ContextRef = nil },
				func(s *SyntheticObservationContext) { s.Provenance.ProducerID = nil },
				func(s *SyntheticObservationContext) { s.Provenance.AsOfBlockHash = nil },
				func(s *SyntheticObservationContext) { s.FinalityBasis = &PublicObservationFinalityBasis{} },
			} {
				altered := scope
				foreign(&altered)
				got, err := DecodeSyntheticObservationV1(altered, wire)
				require.ErrorIs(t, err, ErrForeignSyntheticObservation)
				require.Zero(t, got)
				_, err = ProduceSyntheticObservationV1(altered, observation)
				// A distinct domain is legitimately a different synthetic producer context.
				if altered.Domain == scope.Domain {
					require.ErrorIs(t, err, ErrForeignSyntheticObservation)
				}
			}
			for _, window := range [][2]uint64{{151, 200}, {100, 149}, {200, 100}} {
				altered := scope
				altered.EarliestUnixMs, altered.LatestUnixMs = window[0], window[1]
				got, err := DecodeSyntheticObservationV1(altered, wire)
				require.ErrorIs(t, err, ErrStaleSyntheticObservation)
				require.Zero(t, got)
				_, err = ProduceSyntheticObservationV1(altered, observation)
				require.ErrorIs(t, err, ErrStaleSyntheticObservation)
			}
		})
	}
}

func TestQualSP280SyntheticRejectMalformed(t *testing.T) {
	scope, o := syntheticSP280Fixture("SUBMISSION", "ACKNOWLEDGED")
	wire, err := ProduceSyntheticObservationV1(scope, o)
	require.NoError(t, err)
	for _, malformed := range []string{
		"{", string(wire) + " ", strings.Replace(string(wire), `"domain":`, `"domain":"foreign","domain":`, 1),
		strings.Replace(string(wire), `"domain":`, `"extra":null,"domain":`, 1),
		strings.Replace(string(wire), `"domain":`, `"Domain":`, 1),
		strings.Replace(string(wire), `"observedAtMs":"150"`, `"observedAtMs":null`, 1),
		strings.Replace(string(wire), `"state":"ACKNOWLEDGED"`, `"state":"FINALIZED"`, 1),
	} {
		got, err := DecodeSyntheticObservationV1(scope, []byte(malformed))
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Zero(t, got)
	}
	got, err := DecodeSyntheticObservationV1(scope, []byte(strings.Replace(string(wire), SyntheticObservationVersionV1, "future", 1)))
	require.ErrorIs(t, err, ErrUnsupportedObservationVersion)
	require.Zero(t, got)
	for _, change := range []func(*PublicObservation){
		func(o *PublicObservation) { o.Subject = nil },
		func(o *PublicObservation) { o.Subject.TransactionHash = nil },
		func(o *PublicObservation) { o.Provenance = nil },
		func(o *PublicObservation) { o.Provenance.ProducerID = nil },
		func(o *PublicObservation) { o.Provenance.ProducerVersion = nil },
		func(o *PublicObservation) { o.Provenance.ProducerCommitID = nil },
		func(o *PublicObservation) { o.Provenance.BasisRef = nil },
		func(o *PublicObservation) { o.Provenance.ObservedAtMs = nil },
		func(o *PublicObservation) {
			o.Provenance.ObservedAtMs = observationTestPtr(ObservationUnixMs("not-a-time"))
		},
		func(o *PublicObservation) { o.Availability = ObservationUnavailable; o.State = "UNAVAILABLE" },
		func(o *PublicObservation) { o.Values = []PublicObservationValue{} },
		func(o *PublicObservation) { o.GasRefund = &PublicObservationGasRefund{} },
	} {
		scope, observation := syntheticSP280Fixture("SUBMISSION", "ACKNOWLEDGED")
		change(&observation)
		_, err := ProduceSyntheticObservationV1(scope, observation)
		require.ErrorIs(t, err, ErrMalformedObservation)
	}
	scope, o = syntheticSP280Fixture("PROVISIONAL_EXECUTION", "OBSERVED")
	o.Provenance.AsOfBlockHash = nil
	_, err = ProduceSyntheticObservationV1(scope, o)
	require.ErrorIs(t, err, ErrMalformedObservation)
	scope, o = syntheticSP280Fixture("PREFLIGHT_ADVISORY", "ADVISORY")
	_, err = ProduceSyntheticObservationV1(scope, o)
	require.ErrorIs(t, err, ErrMalformedObservation)
}

package shared

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// T34 V04 M1–M12/C01–C32 (Plan L502/L544, Part A E.19). PRE-ACCEPTANCE
// DEVELOPMENT ONLY. Native facts below are labelled TEST ONLY suppliers;
// neither a supplied report nor its decoder establishes actual effect,
// finality, profile admission, governance, recovery, or economic authority.
func f4Report(t *testing.T, observations ...PublicObservation) ObservationReportV1 {
	t.Helper()
	require.NotNil(t, observations)
	at := time.UnixMilli(250)
	report, err := AssembleObservationReportV1(ObservationAvailable, nil, observations, &at)
	require.NoError(t, err)
	wire, err := EncodeObservationReport(report)
	require.NoError(t, err)
	got, err := DecodeObservationReport(wire)
	require.NoError(t, err)
	require.Equal(t, observations, got.Observations)
	require.Equal(t, ObservationUnixMs("250"), *got.ReportedAtMs)
	return got
}

func f4Synthetic(t *testing.T, kind ObservationKind, state ObservationState) (SyntheticObservationContext, PublicObservation, []byte) {
	t.Helper()
	ctx, o := syntheticSP280Fixture(kind, state)
	wire, err := ProduceSyntheticObservationV1(ctx, o)
	require.NoError(t, err)
	got, err := DecodeSyntheticObservationV1(ctx, wire)
	require.NoError(t, err)
	require.Equal(t, o, got.Observation)
	return ctx, o, wire
}

func f4Limit(kind ObservationKind, availability ObservationAvailability) PublicObservation {
	state := ObservationState("UNKNOWN")
	if availability == ObservationUnavailable || availability == ObservationUnsupported {
		state = "UNAVAILABLE"
	}
	return PublicObservation{Kind: kind, Availability: availability, State: state}
}

func TestQualSP280F4T34PhaseDistinctions(t *testing.T) {
	t.Run("C01_M1_accepted_source_only", func(t *testing.T) {
		_, accepted, _ := f4Synthetic(t, "SUBMISSION", "SOURCE_ACCEPTED")
		r := f4Report(t, accepted)
		require.Len(t, r.Observations, 1)
		require.Equal(t, ObservationState("SOURCE_ACCEPTED"), r.Observations[0].State)
		require.Nil(t, r.Observations[0].FinalityBasis)
		require.Nil(t, r.Observations[0].Values)
		require.Nil(t, r.Observations[0].GasRefund)
	})
	t.Run("C02_M1_M2_M3_provisional_only", func(t *testing.T) {
		_, provisional, _ := f4Synthetic(t, "PROVISIONAL_EXECUTION", "OBSERVED")
		r := f4Report(t, provisional, f4Limit("VALUE_SETTLEMENT", ObservationUnknown))
		require.Equal(t, ObservationState("OBSERVED"), r.Observations[0].State)
		require.Nil(t, r.Observations[0].FinalityBasis)
		require.Equal(t, ObservationState("UNKNOWN"), r.Observations[1].State)
		require.Nil(t, r.Observations[1].Values)
	})
	t.Run("C03_M3_origin_finality_B_unavailable", func(t *testing.T) {
		_, origin, _ := f4Synthetic(t, "CANONICAL_FINALITY", "FINALIZED")
		origin.ObservationRef = observationTestPtr(ObservationOpaqueRef("test-only-origin"))
		b := f4Limit("CANONICAL_FINALITY", ObservationUnavailable)
		b.ObservationRef = observationTestPtr(ObservationOpaqueRef("test-only-consuming-B"))
		b.Subject = origin.Subject
		r := f4Report(t, origin, b, f4Limit("VALUE_SETTLEMENT", ObservationUnknown))
		require.Equal(t, ObservationState("FINALIZED"), r.Observations[0].State)
		require.Equal(t, ObservationUnavailable, r.Observations[1].Availability)
		require.Nil(t, r.Observations[1].FinalityBasis)
		require.Nil(t, r.Observations[2].Values)
	})
	// C04/C25: the existing scoped consumer interprets observations only
	// against the independently supplied current context. The source's real
	// replacement/recovery and dependency set are not installed by this test.
	t.Run("C04_M3_replaced_B_invalidates_old_context", func(t *testing.T) {
		replacement := ObservationHash("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
		for _, phase := range []struct {
			kind  ObservationKind
			state ObservationState
		}{
			{"PROVISIONAL_EXECUTION", "OBSERVED"}, {"CANONICAL_FINALITY", "FINALIZED"},
			{"VALUE_SETTLEMENT", "SETTLED"}, {"SOURCE_COMPLETION", "COMPLETED"},
		} {
			ctx, _, oldWire := f4Synthetic(t, phase.kind, phase.state)
			// TEST ONLY: the selected replacement is supplied by the context
			// owner; the observation itself cannot supply the new coordinates.
			ctx.Provenance.AsOfBlockHash = &replacement
			got, err := DecodeSyntheticObservationV1(ctx, oldWire)
			require.ErrorIs(t, err, ErrForeignSyntheticObservation)
			require.Zero(t, got)
		}
	})
	t.Run("C06_M4_M5_return_generated_not_credited", func(t *testing.T) {
		for _, state := range []ObservationState{"GENERATED", "IN_TRANSIT"} {
			_, ret, _ := f4Synthetic(t, "VALUE_RETURN", state)
			r := f4Report(t, ret)
			require.Equal(t, state, r.Observations[0].State)
			require.NotEmpty(t, r.Observations[0].OriginalValues)
			require.Nil(t, r.Observations[0].Values)
			require.Nil(t, r.Observations[0].FinalityBasis)
			require.Nil(t, r.Observations[0].GasRefund)
		}
	})
	t.Run("C07_M5_original_beneficiary_distinct", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("VALUE_RETURN", "CREDITED")
		conv, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
		require.NoError(t, err)
		holder, err := conv.Encode(bytes.Repeat([]byte{1}, 32))
		require.NoError(t, err)
		beneficiary, err := conv.Encode(bytes.Repeat([]byte{2}, 32))
		require.NoError(t, err)
		o.Subject.HolderAddress = observationTestPtr(ObservationAddress(holder))
		o.Subject.BeneficiaryAddress = observationTestPtr(ObservationAddress(beneficiary))
		ctx.Subject = *o.Subject
		original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
		require.NoError(t, err)
		origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
		require.NoError(t, err)
		coords := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
		// The record gates the returned outcome, while the independent
		// presentation context supplies the value beneficiary.
		record := drwa.SourceReceipt{OriginalHash: original, Outcome: drwa.SourceReceiptReturned, Completed: true}
		wire, err := produceSyntheticReceiptObservation(ctx, record, origin, coords, o)
		require.NoError(t, err)
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.NoError(t, err)
		require.Equal(t, ObservationAddress(holder), *got.Observation.Subject.HolderAddress)
		require.Equal(t, ObservationAddress(beneficiary), *got.Observation.Subject.BeneficiaryAddress)
		require.NotEqual(t, got.Observation.Subject.HolderAddress, got.Observation.Subject.BeneficiaryAddress)
		require.Equal(t, ObservationState("CREDITED"), got.Observation.State)
		// A supplied original beneficiary is not evidence of actual credit.
		// A source refusal before value execution is not a return receipt.
		record.Outcome = drwa.SourceReceiptRefused
		wire, err = produceSyntheticReceiptObservation(ctx, record, origin, coords, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, wire)
	})
	t.Run("C08_M3_M5_pending_completion", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("SOURCE_COMPLETION", "COMPLETED")
		original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
		require.NoError(t, err)
		origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
		require.NoError(t, err)
		coords := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
		// TEST ONLY source record: a pending outcome has no completed receipt.
		pending := drwa.SourceReceipt{OriginalHash: original, Outcome: drwa.SourceReceiptPending}
		raw, err := produceSyntheticReceiptObservation(ctx, pending, origin, coords, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, raw)
		r := f4Report(t, f4Limit("SOURCE_COMPLETION", ObservationUnknown))
		require.Equal(t, ObservationState("UNKNOWN"), r.Observations[0].State)
		require.Nil(t, r.Observations[0].FinalityBasis)
	})
	t.Run("C05_C09_M5_distinct_record_outcomes", func(t *testing.T) {
		var items []PublicObservation
		for _, phase := range []struct {
			kind  ObservationKind
			state ObservationState
		}{
			{"VALUE_SETTLEMENT", "SETTLED"}, {"SOURCE_COMPLETION", "COMPLETED"}, {"ECONOMIC_GAS_REFUND", "REPORTED"},
		} {
			ctx, o := syntheticSP280Fixture(phase.kind, phase.state)
			original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
			require.NoError(t, err)
			origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
			require.NoError(t, err)
			coords := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
			record := drwa.SourceReceipt{OriginalHash: original, Outcome: drwa.SourceReceiptSettled,
				Completed: true, RefundKnown: true, RefundedGas: 7, RefundBeneficiary: bytes.Repeat([]byte{3}, 32)}
			if phase.kind == "ECONOMIC_GAS_REFUND" {
				conv, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
				require.NoError(t, err)
				address, err := conv.Encode(record.RefundBeneficiary)
				require.NoError(t, err)
				o.Subject.BeneficiaryAddress = observationTestPtr(ObservationAddress(address))
				ctx.Subject = *o.Subject
			}
			wire, err := produceSyntheticReceiptObservation(ctx, record, origin, coords, o)
			require.NoError(t, err)
			decoded, err := DecodeSyntheticObservationV1(ctx, wire)
			require.NoError(t, err)
			items = append(items, decoded.Observation)
		}
		r := f4Report(t, items...)
		require.Equal(t, ObservationState("SETTLED"), r.Observations[0].State)
		require.NotEmpty(t, r.Observations[0].Values)
		require.Equal(t, ObservationState("COMPLETED"), r.Observations[1].State)
		require.Nil(t, r.Observations[1].GasRefund)
		require.Nil(t, r.Observations[1].Values)
		require.Equal(t, ObservationUInt("7"), *r.Observations[2].GasRefund.GasUnits)
		require.NotNil(t, r.Observations[2].Subject.BeneficiaryAddress)
		require.Nil(t, r.Observations[2].Values)
	})
	t.Run("C10_C11_M4_carrier_presentation_classes", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("ECONOMIC_GAS_REFUND", "REPORTED")
		original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
		require.NoError(t, err)
		origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
		require.NoError(t, err)
		coords := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
		r := drwa.NativeLifecycleReceipt{OriginalHash: original, Coordinates: coords, LocalRefund: true, RefundGas: 7, RefundAtomic: big.NewInt(19), RefundBeneficiary: bytes.Repeat([]byte{2}, 32)}
		conv, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
		require.NoError(t, err)
		address, err := conv.Encode(r.RefundBeneficiary)
		require.NoError(t, err)
		o.Subject.BeneficiaryAddress = observationTestPtr(ObservationAddress(address))
		ctx.Subject = *o.Subject
		o.GasRefund.AmountAtomic = observationTestPtr(ObservationUInt("19"))
		o.GasRefund.PresentationClass = "INFORMATIONAL"
		raw, err := produceSyntheticLifecycleObservation(ctx, r, origin, coords, o)
		require.NoError(t, err)
		info, err := DecodeSyntheticObservationV1(ctx, raw)
		require.NoError(t, err)
		_, executable, _ := f4Synthetic(t, "ECONOMIC_GAS_REFUND", "REPORTED")
		got := f4Report(t, info.Observation, executable, f4Limit("SOURCE_COMPLETION", ObservationUnknown))
		require.Equal(t, ObservationRefundClass("INFORMATIONAL"), got.Observations[0].GasRefund.PresentationClass)
		require.Equal(t, ObservationRefundClass("EXECUTABLE"), got.Observations[1].GasRefund.PresentationClass)
		require.Equal(t, ObservationState("UNKNOWN"), got.Observations[2].State)
		require.Nil(t, got.Observations[2].GasRefund)
		// A remote emission is not a locally credited gas refund.
		r.LocalRefund = false
		raw, err = produceSyntheticLifecycleObservation(ctx, r, origin, coords, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, raw)
	})
	t.Run("C12_M4_ordered_value_vectors", TestQualSP280OrderedPublicValueRepresentation)
}

func TestQualSP280F4T34ProvenanceAndAvailability(t *testing.T) {
	t.Run("M2_explicit_subject_provenance_and_membership", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("CANONICAL_FINALITY", "FINALIZED")
		// Distinct supplied identities and coordinates, not a label-derived
		// substitute. Previous native linkage remains a native-reader field.
		o.Subject.RecordRef = observationTestPtr(ObservationOpaqueRef("test-only-record"))
		o.Subject.TokenID = observationTestPtr(ObservationTokenID("DEMO-abcdef"))
		o.Subject.TokenNonce = observationTestPtr(ObservationUInt64("0"))
		o.Subject.PolicyVersionRef = observationTestPtr(ObservationPublicLabel("test-only-policy"))
		o.Subject.PolicyEpoch = observationTestPtr(uint32(7))
		o.Subject.OriginalTransactionHash = observationTestPtr(ObservationHash("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"))
		ctx.Subject = *o.Subject
		o.FinalityBasis.BlockEpoch = observationTestPtr(uint32(7))
		wire, err := ProduceSyntheticObservationV1(ctx, o)
		require.NoError(t, err)
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.NoError(t, err)
		require.Equal(t, o.Subject, got.Observation.Subject)
		require.Equal(t, o.Provenance, got.Observation.Provenance)
		require.Equal(t, o.FinalityBasis, got.Observation.FinalityBasis)
		require.NotEqual(t, got.Observation.Subject.OriginalTransactionHash, got.Observation.Subject.TransactionHash)
		require.Nil(t, got.Observation.Subject.HolderAddress)
		require.Nil(t, got.Observation.Subject.BeneficiaryAddress)
	})
	t.Run("M6_all_limitation_states_remain_neutral", func(t *testing.T) {
		for _, availability := range []ObservationAvailability{ObservationUnknown, ObservationUnavailable, ObservationStale, ObservationMalformed, ObservationConflicting, ObservationUnsupported} {
			r := f4Report(t, f4Limit("SOURCE_COMPLETION", availability), f4Limit("ECONOMIC_GAS_REFUND", availability))
			for _, o := range r.Observations {
				require.Equal(t, availability, o.Availability)
				require.Contains(t, []ObservationState{"UNKNOWN", "UNAVAILABLE"}, o.State)
				require.Nil(t, o.FinalityBasis)
				require.Nil(t, o.Values)
				require.Nil(t, o.GasRefund)
			}
		}
	})
	t.Run("C13_M2_M6_missing_evidence", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("PROVISIONAL_EXECUTION", "OBSERVED")
		o.Provenance = nil
		wire, err := ProduceSyntheticObservationV1(ctx, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, wire)
		r := f4Report(t, f4Limit("PROVISIONAL_EXECUTION", ObservationUnavailable))
		require.Nil(t, r.Observations[0].Provenance)
		require.Nil(t, r.Observations[0].Values)
	})
	t.Run("C14_M6_M11_malformed_quantity", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("VALUE_SETTLEMENT", "SETTLED")
		o.Values[0].QuantityAtomic = "1.5"
		wire, err := ProduceSyntheticObservationV1(ctx, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Nil(t, wire)
	})
	t.Run("C15_C16_C17_M2_M6_independent_identity_context", func(t *testing.T) {
		ctx, o := syntheticSP280Fixture("PROVISIONAL_EXECUTION", "OBSERVED")
		o.Subject.PolicyVersionRef = observationTestPtr(ObservationPublicLabel("test-only-profile-1"))
		o.Subject.PolicyEpoch = observationTestPtr(uint32(7))
		ctx.Subject = *o.Subject
		wire, err := ProduceSyntheticObservationV1(ctx, o)
		require.NoError(t, err)
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.NoError(t, err)
		require.Equal(t, o, got.Observation)
		for _, supply := range []struct {
			id         string
			newContext func(*SyntheticObservationContext)
		}{
			{"C15_original", func(c *SyntheticObservationContext) { c.Subject.OriginalTransactionHash = nil }},
			{"C16_shard", func(c *SyntheticObservationContext) { c.Provenance.ExecutionShard = observationTestPtr(uint32(2)) }},
			{"C17_profile", func(c *SyntheticObservationContext) {
				c.Subject.PolicyVersionRef = observationTestPtr(ObservationPublicLabel("test-only-profile-2"))
			}},
			{"C17_generation", func(c *SyntheticObservationContext) { c.Subject.PolicyEpoch = observationTestPtr(uint32(8)) }},
		} {
			t.Run(supply.id, func(t *testing.T) {
				current := ctx
				supply.newContext(&current)
				decoded, err := DecodeSyntheticObservationV1(current, wire)
				require.ErrorIs(t, err, ErrForeignSyntheticObservation)
				require.Zero(t, decoded)
			})
		}
	})
	t.Run("C18_M4_M6_unsupported_carrier", func(t *testing.T) {
		report, err := AssembleObservationReportV1(ObservationAvailable, nil, []PublicObservation{
			{Kind: "FUTURE_CARRIER", Availability: ObservationAvailable, State: "OBSERVED"},
		}, nil)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Zero(t, report)
		neutral := f4Report(t, f4Limit("PROVISIONAL_EXECUTION", ObservationUnsupported))
		require.Equal(t, ObservationState("UNAVAILABLE"), neutral.Observations[0].State)
	})
	t.Run("C19_M6_M12_unsupported_schema", TestQualSP280PresentationEnvelopeVersionAndTransportSeparation)
	t.Run("C20_M2_M6_stale_coordinates_and_time", func(t *testing.T) {
		ctx, _, wire := f4Synthetic(t, "PROVISIONAL_EXECUTION", "OBSERVED")
		ctx.EarliestUnixMs = 151
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.ErrorIs(t, err, ErrStaleSyntheticObservation)
		require.Zero(t, got)
		r := f4Report(t, f4Limit("CANONICAL_FINALITY", ObservationStale))
		require.Equal(t, ObservationState("UNKNOWN"), r.Observations[0].State)
		require.Nil(t, r.Observations[0].FinalityBasis)
	})
	t.Run("C21_M6_M7_conflicting_producers", func(t *testing.T) {
		a := f4Limit("VALUE_SETTLEMENT", ObservationConflicting)
		b := a
		a.Provenance = &PublicObservationProvenance{ProducerID: observationTestPtr(ObservationPublicLabel("test-only-source-A"))}
		b.Provenance = &PublicObservationProvenance{ProducerID: observationTestPtr(ObservationPublicLabel("test-only-source-B"))}
		r := f4Report(t, a, b)
		require.NotEqual(t, r.Observations[0].Provenance, r.Observations[1].Provenance)
		for _, o := range r.Observations {
			require.Equal(t, ObservationConflicting, o.Availability)
			require.Equal(t, ObservationState("UNKNOWN"), o.State)
			require.Nil(t, o.Values)
		}
	})
	t.Run("C22_M7_same_identity_read_only", func(t *testing.T) {
		ctx, o, wire := f4Synthetic(t, "SUBMISSION", "ACKNOWLEDGED")
		for i := 0; i < 2; i++ {
			got, err := DecodeSyntheticObservationV1(ctx, wire)
			require.NoError(t, err)
			require.Equal(t, o, got.Observation)
			encoded, err := ProduceSyntheticObservationV1(ctx, got.Observation)
			require.NoError(t, err)
			require.Equal(t, wire, encoded)
		}
		// The production assembler is not an authoritative deduplicator.
		// It cannot erase distinct provenance or phase from supplied claims.
	})
	t.Run("C23_M7_reordered_phase_readback", func(t *testing.T) {
		_, submitted, _ := f4Synthetic(t, "SUBMISSION", "SOURCE_ACCEPTED")
		_, provisional, _ := f4Synthetic(t, "PROVISIONAL_EXECUTION", "OBSERVED")
		_, final, _ := f4Synthetic(t, "CANONICAL_FINALITY", "FINALIZED")
		r := f4Report(t, final, submitted, provisional)
		require.Equal(t, []PublicObservation{final, submitted, provisional}, r.Observations)
		require.Nil(t, r.Observations[1].FinalityBasis)
		require.Nil(t, r.Observations[2].FinalityBasis)
	})
	t.Run("C24_M7_M12_unavailable_then_readback", func(t *testing.T) {
		ctx, o, wire := f4Synthetic(t, "PROVISIONAL_EXECUTION", "OBSERVED")
		r := f4Report(t, f4Limit("PROVISIONAL_EXECUTION", ObservationUnavailable))
		require.Nil(t, r.Observations[0].Values)
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.NoError(t, err)
		require.Equal(t, o, got.Observation)
	})
	t.Run("C25_M3_M7_M12_replacement_readback", func(t *testing.T) {
		old, _, oldWire := f4Synthetic(t, "CANONICAL_FINALITY", "FINALIZED")
		current, o := syntheticSP280Fixture("CANONICAL_FINALITY", "FINALIZED")
		h := ObservationHash("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
		current.Provenance.AsOfBlockHash = &h
		o.Provenance.AsOfBlockHash = &h
		current.FinalityBasis.BlockHash = &h
		// TEST ONLY: a later selected source supplies the replacement fact.
		wire, err := ProduceSyntheticObservationV1(current, o)
		require.NoError(t, err)
		got, err := DecodeSyntheticObservationV1(current, wire)
		require.NoError(t, err)
		require.Equal(t, o, got.Observation)
		require.NotEqual(t, oldWire, wire)
		previous, err := DecodeSyntheticObservationV1(old, oldWire)
		require.NoError(t, err)
		require.NotEqual(t, previous.Observation.FinalityBasis, got.Observation.FinalityBasis)
	})
}

// M8/M9 and C26/27/31/32: a later owner supplies a prediction or lineage;
// R86 has no executing-coordinate evaluator or native governance ACK kind.
// Assert the actual presentation boundary, not a synthetic implementation
// of the later producer. No permission or source-completion is fabricated.
func TestQualSP280F4T34AdvisoryAndGovernanceBoundary(t *testing.T) {
	t.Run("C26_M8_expiry_boundary_advisory_only", func(t *testing.T) {
		for _, coordinate := range []ObservationUnixMs{"149", "150", "151"} {
			// TEST ONLY supplier reports indeterminate near the boundary.
			o := PublicObservation{Kind: "PREFLIGHT_ADVISORY", State: "INDETERMINATE", Availability: ObservationAvailable,
				Provenance: &PublicObservationProvenance{ObservedAtMs: &coordinate}}
			got := f4Report(t, o).Observations[0]
			require.Equal(t, ObservationState("INDETERMINATE"), got.State)
			require.Equal(t, coordinate, *got.Provenance.ObservedAtMs)
			require.Nil(t, got.FinalityBasis)
			require.Nil(t, got.Values)
			require.Nil(t, got.GasRefund)
		}
	})
	t.Run("C27_M8_pending_change_indeterminate", func(t *testing.T) {
		o := PublicObservation{Kind: "PREFLIGHT_ADVISORY", State: "INDETERMINATE", Availability: ObservationAvailable,
			Subject: &PublicObservationSubject{PolicyVersionRef: observationTestPtr(ObservationPublicLabel("test-only-pending-change"))}}
		got := f4Report(t, o).Observations[0]
		require.Equal(t, ObservationState("INDETERMINATE"), got.State)
		require.Nil(t, got.FinalityBasis)
		require.Nil(t, got.Values)
	})
	t.Run("C31_M9_incomplete_ack_not_completed", func(t *testing.T) {
		o := f4Limit("SOURCE_COMPLETION", ObservationUnavailable)
		o.Subject = &PublicObservationSubject{RecordRef: observationTestPtr(ObservationOpaqueRef("test-only-incomplete-ack"))}
		got := f4Report(t, o).Observations[0]
		require.Equal(t, ObservationState("UNAVAILABLE"), got.State)
		require.Nil(t, got.FinalityBasis)
		require.Nil(t, got.GasRefund)
		report, err := AssembleObservationReportV1(ObservationAvailable, nil, []PublicObservation{
			{Kind: "GOVERNANCE_ACK", State: "COMPLETED", Availability: ObservationAvailable},
		}, nil)
		require.ErrorIs(t, err, ErrMalformedObservation)
		require.Zero(t, report)
	})
	t.Run("C32_M9_closed_current_and_fresh_lineage", func(t *testing.T) {
		old := f4Limit("SOURCE_COMPLETION", ObservationUnknown)
		old.Subject = &PublicObservationSubject{RecordRef: observationTestPtr(ObservationOpaqueRef("test-only-closed-current")), PolicyEpoch: observationTestPtr(uint32(7))}
		fresh := PublicObservation{Kind: "PREFLIGHT_ADVISORY", Availability: ObservationAvailable, State: "INDETERMINATE",
			Subject: &PublicObservationSubject{RecordRef: observationTestPtr(ObservationOpaqueRef("test-only-new-current")), PolicyEpoch: observationTestPtr(uint32(8))}}
		r := f4Report(t, old, fresh)
		require.NotEqual(t, r.Observations[0].Subject.RecordRef, r.Observations[1].Subject.RecordRef)
		require.Equal(t, uint32(7), *r.Observations[0].Subject.PolicyEpoch)
		require.Equal(t, uint32(8), *r.Observations[1].Subject.PolicyEpoch)
		require.Equal(t, ObservationState("UNKNOWN"), r.Observations[0].State)
		require.Equal(t, ObservationState("INDETERMINATE"), r.Observations[1].State)
		require.Nil(t, r.Observations[0].FinalityBasis)
		require.Nil(t, r.Observations[1].FinalityBasis)
	})
}

func TestQualSP280F4T34WireCompatibility(t *testing.T) {
	t.Run("C28_M11_ordinary_wire", TestQualSP280PublicObservationWireTypes)
	t.Run("M12_producer_decoder_environment", func(t *testing.T) {
		ctx, o, wire := f4Synthetic(t, "PROVISIONAL_EXECUTION", "OBSERVED")
		got, err := DecodeSyntheticObservationV1(ctx, wire)
		require.NoError(t, err)
		require.Equal(t, SyntheticObservationVersionV1, got.SchemaVersion)
		require.Equal(t, ctx.Domain, got.Domain)
		require.Equal(t, o.Provenance, got.Observation.Provenance)
		// Synthetic wire is deliberately not a public report.
		before := bytes.Clone(wire)
		report, err := DecodeObservationReport(wire)
		require.ErrorIs(t, err, ErrUnsupportedObservationVersion)
		require.Nil(t, report.Observations)
		require.Equal(t, before, wire)
		decoded, err := json.Marshal(got)
		require.NoError(t, err)
		require.Equal(t, wire, decoded)
	})
}

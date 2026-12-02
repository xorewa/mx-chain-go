package shared

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
)

// SyntheticObservationVersionV1 is an experimental profile only. It is not
// the public observation schema, a native receipt, or authority to act.
const SyntheticObservationVersionV1 = "drwa-synthetic-observation-v1"

var (
	ErrForeignSyntheticObservation = errors.New("synthetic observation context mismatch")
	ErrStaleSyntheticObservation   = errors.New("synthetic observation outside freshness window")
)

// SyntheticObservationV1 binds one display observation to an explicit domain.
// It intentionally cannot be returned as an ordinary observation report.
type SyntheticObservationV1 struct {
	SchemaVersion string            `json:"schemaVersion"`
	Domain        string            `json:"domain"`
	Observation   PublicObservation `json:"observation"`
}

// SyntheticObservationContext is supplied independently by the synthetic
// consumer. Provenance describes the expected source and chain coordinates,
// excluding ObservedAtMs. Freshness bounds are explicit inclusive Unix-ms
// limits; no wall clock or production service target is selected here.
type SyntheticObservationContext struct {
	Domain         string
	Kind           ObservationKind
	Subject        PublicObservationSubject
	Provenance     PublicObservationProvenance
	FinalityBasis  *PublicObservationFinalityBasis
	EarliestUnixMs uint64
	LatestUnixMs   uint64
}

// ProduceSyntheticObservationV1 encodes a single independently scoped
// synthetic observation. No native status or record is inferred here.
func ProduceSyntheticObservationV1(context SyntheticObservationContext, observation PublicObservation) ([]byte, error) {
	envelope := SyntheticObservationV1{SyntheticObservationVersionV1, context.Domain, observation}
	if err := validateSyntheticObservation(context, envelope); err != nil {
		return nil, err
	}
	return json.Marshal(envelope)
}

// DecodeSyntheticObservationV1 recognizes only the experimental canonical
// encoding. Missing, duplicate, additional or malformed members, including
// differently cased names, cannot supply a partial observation.
func DecodeSyntheticObservationV1(context SyntheticObservationContext, wire []byte) (SyntheticObservationV1, error) {
	var envelope SyntheticObservationV1
	if json.Unmarshal(wire, &envelope) != nil {
		return SyntheticObservationV1{}, ErrMalformedObservation
	}
	if envelope.SchemaVersion != SyntheticObservationVersionV1 {
		return SyntheticObservationV1{}, ErrUnsupportedObservationVersion
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, wire) {
		return SyntheticObservationV1{}, ErrMalformedObservation
	}
	if err := validateSyntheticObservation(context, envelope); err != nil {
		return SyntheticObservationV1{}, err
	}
	return envelope, nil
}

func validateSyntheticObservation(context SyntheticObservationContext, envelope SyntheticObservationV1) error {
	o := envelope.Observation
	if !validObservationText(envelope.Domain) || !validObservationPrimitives(reflect.ValueOf(o)) ||
		!validPublicObservation(o) || o.Availability != ObservationAvailable ||
		o.Subject == nil || o.Subject.TransactionHash == nil || o.Provenance == nil ||
		o.Provenance.ProducerID == nil || o.Provenance.ProducerVersion == nil ||
		o.Provenance.ProducerCommitID == nil || o.Provenance.BasisRef == nil ||
		o.Provenance.ObservedAtMs == nil || !validSyntheticObservationKind(o) {
		return ErrMalformedObservation
	}
	provenance := *o.Provenance
	provenance.ObservedAtMs = nil
	if envelope.Domain != context.Domain || o.Kind != context.Kind ||
		!reflect.DeepEqual(*o.Subject, context.Subject) || !reflect.DeepEqual(provenance, context.Provenance) ||
		!reflect.DeepEqual(o.FinalityBasis, context.FinalityBasis) {
		return ErrForeignSyntheticObservation
	}
	observed, err := strconv.ParseUint(string(*o.Provenance.ObservedAtMs), 10, 64)
	if err != nil || context.EarliestUnixMs > context.LatestUnixMs ||
		observed < context.EarliestUnixMs || observed > context.LatestUnixMs {
		return ErrStaleSyntheticObservation
	}
	return nil
}

func validSyntheticObservationKind(o PublicObservation) bool {
	if o.Kind != "SUBMISSION" && (o.Provenance.ExecutionObjectHash == nil ||
		o.Provenance.ExecutionShard == nil || o.Provenance.AsOfBlockHash == nil ||
		o.Provenance.AsOfBlockNonce == nil || o.Provenance.AsOfBlockRound == nil ||
		o.Provenance.AsOfShard == nil) {
		return false
	}
	if o.Kind != "ECONOMIC_GAS_REFUND" && o.GasRefund != nil {
		return false
	}
	noValues := o.Values == nil && o.OriginalValues == nil
	final := completePublicMembership(o.FinalityBasis)
	effect := o.Subject.EffectRef != nil && o.Subject.ContextRef != nil && o.Subject.OriginalTransactionHash != nil
	switch o.Kind {
	case "SUBMISSION", "PROVISIONAL_EXECUTION":
		return noValues && o.FinalityBasis == nil && o.GasRefund == nil
	case "CANONICAL_FINALITY":
		return noValues && final
	case "VALUE_SETTLEMENT":
		return effect && final && len(o.Values) > 0
	case "VALUE_RETURN":
		return effect && len(o.OriginalValues) > 0 &&
			((o.State == "CREDITED" && final && len(o.Values) > 0) ||
				(o.State != "CREDITED" && o.FinalityBasis == nil && o.Values == nil))
	case "ECONOMIC_GAS_REFUND":
		return noValues && final && o.GasRefund != nil && o.GasRefund.AmountAtomic != nil &&
			o.GasRefund.GasUnits != nil && (o.GasRefund.PresentationClass == "INFORMATIONAL" ||
			o.GasRefund.PresentationClass == "EXECUTABLE")
	case "SOURCE_COMPLETION":
		return effect && final && noValues
	default:
		return false
	}
}

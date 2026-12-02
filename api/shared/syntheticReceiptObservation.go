package shared

import (
	"encoding/hex"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// ProduceSyntheticReceiptObservationV1 gates a synthetic display observation
// on a canonical durable source receipt. The receipt supplies the outcome,
// final gas/refund facts and source-completion state. It does NOT prove token
// amounts, destination membership or an EGLD atomic amount. Those display
// fields still need independent evidence before this experimental projection
// can be installed in a native producer or public endpoint.
func ProduceSyntheticReceiptObservationV1(context SyntheticObservationContext, receipt *drwa.CanonicalSourceReceipt, observation PublicObservation) ([]byte, error) {
	record, origin, asOf := receipt.Snapshot()
	return produceSyntheticReceiptObservation(context, record, origin, asOf, observation)
}

func produceSyntheticReceiptObservation(context SyntheticObservationContext, record drwa.SourceReceipt, origin []byte,
	asOf drwa.SourceReceiptCoordinates, o PublicObservation) ([]byte, error) {
	if len(origin) == 0 || o.Subject == nil || o.Subject.OriginalTransactionHash == nil ||
		string(*o.Subject.OriginalTransactionHash) != hex.EncodeToString(record.OriginalHash) ||
		o.Provenance == nil || o.Provenance.AsOfBlockHash == nil || o.Provenance.AsOfBlockNonce == nil ||
		o.Provenance.AsOfBlockRound == nil || o.Provenance.AsOfShard == nil ||
		string(*o.Provenance.AsOfBlockHash) != hex.EncodeToString(origin) ||
		string(*o.Provenance.AsOfBlockNonce) != strconv.FormatUint(asOf.Nonce, 10) ||
		string(*o.Provenance.AsOfBlockRound) != strconv.FormatUint(asOf.Round, 10) || *o.Provenance.AsOfShard != asOf.Shard {
		return nil, ErrForeignSyntheticObservation
	}
	switch context.Kind {
	case "VALUE_SETTLEMENT":
		if record.Outcome != drwa.SourceReceiptSettled || o.State != "SETTLED" {
			return nil, ErrMalformedObservation
		}
	case "VALUE_RETURN":
		// Source receipt returns do not attest a merely generated or in-transit
		// result. Only an explicitly recorded return can be displayed here.
		if record.Outcome != drwa.SourceReceiptReturned || !record.Completed || o.State != "CREDITED" {
			return nil, ErrMalformedObservation
		}
	case "ECONOMIC_GAS_REFUND":
		if !record.RefundKnown || o.State != "REPORTED" || o.GasRefund == nil || o.GasRefund.GasUnits == nil ||
			string(*o.GasRefund.GasUnits) != strconv.FormatUint(record.RefundedGas, 10) {
			return nil, ErrMalformedObservation
		}
		if record.RefundedGas != 0 {
			converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
			if err != nil {
				return nil, ErrMalformedObservation
			}
			address, err := converter.Encode(record.RefundBeneficiary)
			if err != nil || o.Subject.BeneficiaryAddress == nil || string(*o.Subject.BeneficiaryAddress) != address {
				return nil, ErrMalformedObservation
			}
		}
	case "SOURCE_COMPLETION":
		if !record.Completed || o.State != "COMPLETED" {
			return nil, ErrMalformedObservation
		}
	default:
		return nil, ErrMalformedObservation
	}
	return ProduceSyntheticObservationV1(context, o)
}

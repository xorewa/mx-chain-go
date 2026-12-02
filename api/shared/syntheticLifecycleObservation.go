package shared

import (
	"encoding/hex"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// ProduceSyntheticLifecycleObservationV1 projects a proved native lifecycle
// execution stage. A remote refund emission is not a credited refund, and a
// native completion marker is not final source completion. These facts must
// never be promoted to value settlement, return, or source completion.
func ProduceSyntheticLifecycleObservationV1(context SyntheticObservationContext, receipt *drwa.CanonicalLifecycleReceipt, o PublicObservation) ([]byte, error) {
	r, origin, asOf := receipt.Snapshot()
	return produceSyntheticLifecycleObservation(context, r, origin, asOf, o)
}

func produceSyntheticLifecycleObservation(context SyntheticObservationContext, r drwa.NativeLifecycleReceipt, origin []byte,
	asOf drwa.SourceReceiptCoordinates, o PublicObservation) ([]byte, error) {
	if len(origin) == 0 || o.Subject == nil || o.Subject.OriginalTransactionHash == nil ||
		string(*o.Subject.OriginalTransactionHash) != hex.EncodeToString(r.OriginalHash) ||
		o.Provenance == nil || o.Provenance.ExecutionShard == nil || *o.Provenance.ExecutionShard != r.Coordinates.Shard ||
		o.Provenance.AsOfBlockHash == nil || o.Provenance.AsOfBlockNonce == nil || o.Provenance.AsOfBlockRound == nil || o.Provenance.AsOfShard == nil ||
		string(*o.Provenance.AsOfBlockHash) != hex.EncodeToString(origin) ||
		string(*o.Provenance.AsOfBlockNonce) != strconv.FormatUint(asOf.Nonce, 10) ||
		string(*o.Provenance.AsOfBlockRound) != strconv.FormatUint(asOf.Round, 10) || *o.Provenance.AsOfShard != asOf.Shard {
		return nil, ErrForeignSyntheticObservation
	}
	switch context.Kind {
	case "PROVISIONAL_EXECUTION":
		if o.State != "OBSERVED" {
			return nil, ErrMalformedObservation
		}
	case "ECONOMIC_GAS_REFUND":
		if !r.LocalRefund || o.State != "REPORTED" || o.GasRefund == nil ||
			o.GasRefund.PresentationClass != "INFORMATIONAL" || o.GasRefund.GasUnits == nil ||
			string(*o.GasRefund.GasUnits) != strconv.FormatUint(r.RefundGas, 10) ||
			o.GasRefund.AmountAtomic == nil || string(*o.GasRefund.AmountAtomic) != r.RefundAtomic.String() {
			return nil, ErrMalformedObservation
		}
		converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
		if err != nil {
			return nil, ErrMalformedObservation
		}
		address, err := converter.Encode(r.RefundBeneficiary)
		if err != nil || o.Subject.BeneficiaryAddress == nil || string(*o.Subject.BeneficiaryAddress) != address {
			return nil, ErrMalformedObservation
		}
	default:
		return nil, ErrMalformedObservation
	}
	return ProduceSyntheticObservationV1(context, o)
}

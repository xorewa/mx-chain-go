package shared

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualSP280SyntheticLifecycleProjection(t *testing.T) {
	for _, kind := range []ObservationKind{"PROVISIONAL_EXECUTION", "ECONOMIC_GAS_REFUND"} {
		state := ObservationState("OBSERVED")
		if kind == "ECONOMIC_GAS_REFUND" {
			state = "REPORTED"
		}
		scope, o := syntheticSP280Fixture(kind, state)
		original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
		require.NoError(t, err)
		origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
		require.NoError(t, err)
		coords := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
		r := drwa.NativeLifecycleReceipt{OriginalHash: original, Coordinates: coords, LocalRefund: true, RefundGas: 7, RefundAtomic: big.NewInt(19), RefundBeneficiary: bytes.Repeat([]byte{2}, 32)}
		if o.GasRefund != nil {
			c, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
			require.NoError(t, err)
			address, err := c.Encode(r.RefundBeneficiary)
			require.NoError(t, err)
			o.Subject.BeneficiaryAddress = observationTestPtr(ObservationAddress(address))
			scope.Subject = *o.Subject
			o.GasRefund.AmountAtomic = observationTestPtr(ObservationUInt("19"))
			o.GasRefund.PresentationClass = "INFORMATIONAL"
		}
		wire, err := produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
		require.NoError(t, err)
		decoded, err := DecodeSyntheticObservationV1(scope, wire)
		require.NoError(t, err)
		require.Equal(t, o, decoded.Observation)
		_, err = ProduceSyntheticLifecycleObservationV1(scope, nil, o)
		require.ErrorIs(t, err, ErrForeignSyntheticObservation)
		_, err = produceSyntheticLifecycleObservation(scope, r, []byte{1}, coords, o)
		require.ErrorIs(t, err, ErrForeignSyntheticObservation)
		if o.GasRefund == nil {
			o.State = "COMPLETED"
			_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
			o.State = "OBSERVED"
		}
		if o.GasRefund != nil {
			r.RefundBeneficiary = nil
			_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
			r.RefundBeneficiary = bytes.Repeat([]byte{3}, 32)
			_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
			r.RefundBeneficiary = bytes.Repeat([]byte{2}, 32)
			r.LocalRefund = false
			_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
			r.LocalRefund = true
			r.RefundAtomic = big.NewInt(20)
			_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
		}
		scope.Kind = "SOURCE_COMPLETION"
		_, err = produceSyntheticLifecycleObservation(scope, r, origin, coords, o)
		require.ErrorIs(t, err, ErrMalformedObservation)
	}
}

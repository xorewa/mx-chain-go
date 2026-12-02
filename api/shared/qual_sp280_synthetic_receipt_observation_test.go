package shared

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualSP280SyntheticReceiptProjection(t *testing.T) {
	for _, tc := range []struct {
		kind    ObservationKind
		state   ObservationState
		outcome drwa.SourceReceiptOutcome
	}{
		{"VALUE_SETTLEMENT", "SETTLED", drwa.SourceReceiptSettled},
		{"VALUE_RETURN", "CREDITED", drwa.SourceReceiptReturned},
		{"ECONOMIC_GAS_REFUND", "REPORTED", drwa.SourceReceiptSettled},
		{"SOURCE_COMPLETION", "COMPLETED", drwa.SourceReceiptSettled},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			scope, o := syntheticSP280Fixture(tc.kind, tc.state)
			original, err := hex.DecodeString(string(*o.Subject.OriginalTransactionHash))
			require.NoError(t, err)
			origin, err := hex.DecodeString(string(*o.Provenance.AsOfBlockHash))
			require.NoError(t, err)
			coordinates := drwa.SourceReceiptCoordinates{Shard: 1, Nonce: 42, Round: 42}
			record := drwa.SourceReceipt{OriginalHash: original, Outcome: tc.outcome, Completed: true, RefundKnown: true, RefundedGas: 7, RefundBeneficiary: bytes.Repeat([]byte{2}, 32)}
			if o.GasRefund != nil {
				c, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
				require.NoError(t, err)
				address, err := c.Encode(record.RefundBeneficiary)
				require.NoError(t, err)
				o.Subject.BeneficiaryAddress = observationTestPtr(ObservationAddress(address))
				scope.Subject = *o.Subject
			}
			wire, err := produceSyntheticReceiptObservation(scope, record, origin, coordinates, o)
			require.NoError(t, err)
			decoded, err := DecodeSyntheticObservationV1(scope, wire)
			require.NoError(t, err)
			require.Equal(t, o, decoded.Observation)
			_, err = ProduceSyntheticReceiptObservationV1(scope, nil, o)
			require.ErrorIs(t, err, ErrForeignSyntheticObservation)
			_, err = produceSyntheticReceiptObservation(scope, record, []byte{1}, coordinates, o)
			require.ErrorIs(t, err, ErrForeignSyntheticObservation)
			refused := record
			refused.Outcome, refused.Completed, refused.RefundKnown = drwa.SourceReceiptRefused, false, false
			_, err = produceSyntheticReceiptObservation(scope, refused, origin, coordinates, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
			if o.GasRefund != nil {
				bad := record
				bad.RefundedGas++
				_, err = produceSyntheticReceiptObservation(scope, bad, origin, coordinates, o)
				require.ErrorIs(t, err, ErrMalformedObservation)
				bad = record
				bad.RefundBeneficiary = bytes.Repeat([]byte{3}, 32)
				_, err = produceSyntheticReceiptObservation(scope, bad, origin, coordinates, o)
				require.ErrorIs(t, err, ErrMalformedObservation)
				bad = record
				bad.RefundedGas = 0
				o.GasRefund.GasUnits = observationTestPtr(ObservationUInt("0"))
				_, err = produceSyntheticReceiptObservation(scope, bad, origin, coordinates, o)
				require.NoError(t, err)
			}
			scope.Kind = "SUBMISSION"
			_, err = produceSyntheticReceiptObservation(scope, record, origin, coordinates, o)
			require.ErrorIs(t, err, ErrMalformedObservation)
		})
	}
}

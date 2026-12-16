package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58RecipientHeaderSource struct {
	HeaderTimeSource
	current *HeaderTimeContext
}

func (s *x58RecipientHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.current, nil
}

// TEST-ONLY physical result widths and the source-effect specimen. The
// resource owner under test reads the exact existing encoded source items.
func TestC2JNativeRecipientResources(t *testing.T) {
	_, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{})
	require.Error(t, err, "an absent owner must not allocate continuation gas")
	w := newClaudeCovRecipientWorld(t)
	effect := w.s.decoded(t)
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: w.owner.args.Setup, Funding: w.s.funding, Source: w.owner.args.Source,
		DataBytes: 512, BaselineBytes: 64})
	require.NoError(t, err)
	require.False(t, resources.IsInterfaceNil())
	var absent *NativeDirectFTRecipientResources
	require.True(t, absent.IsInterfaceNil())
	header := w.w.setup.context
	require.Error(t, resources.VerifyNativeDirectFTContinuation(nil, valueEffectIdentity{}, CarrierReservation{}))
	continuationPrice := CarrierPrice{Source: w.s.price.Source, Destination: effect.record.destinationGas,
		Success: effect.record.successGas, Refund: effect.record.refundGas, Completion: effect.record.completionGas}
	continuation := CarrierReservation{Identity: bytes.Clone(effect.fundingContext.priceIdentity), Price: continuationPrice, Legs: 1}
	selectedSource := resources.args.Setup.source
	resources.args.Setup.source = &x58RecipientHeaderSource{current: header}
	require.Error(t, resources.VerifyNativeDirectFTContinuation(&HeaderTimeContext{}, effect.identity, continuation),
		"an independent evaluation context cannot authorize the current continuation")
	require.Error(t, resources.VerifyNativeDirectFTContinuation(header, effect.identity, continuation),
		"the detached source specimen cannot supply complete lease authentication")
	resources.args.Setup.source = selectedSource
	_, err = absent.VerifyRecipientSettlementAllocation(header, effect)
	require.Error(t, err)
	_, err = resources.VerifyRecipientSettlementAllocation(nil, effect)
	require.Error(t, err)
	_, err = resources.VerifyRecipientRefundAllocation(nil, effect)
	require.Error(t, err)
	allocation, err := resources.VerifyRecipientSettlementAllocation(header, effect)
	require.NoError(t, err)
	require.EqualValues(t, 590, allocation.carrierGas)
	require.EqualValues(t, 300, allocation.destinationGas)
	require.EqualValues(t, 270, allocation.resultGas, "result transports outcome and completion")
	refundAllocation, err := resources.VerifyRecipientRefundAllocation(header, effect)
	require.NoError(t, err)
	require.EqualValues(t, 590, refundAllocation.carrierGas)
	require.EqualValues(t, 300, refundAllocation.destinationGas)
	require.EqualValues(t, 290, refundAllocation.resultGas, "one full return and completion")
	require.Equal(t, allocation.limits, refundAllocation.limits)
	// The refund partition is checked separately from the settlement partition.
	// A changed source record cannot borrow the retained carrier allocation.
	wrongRefund := *effect
	changedRecord := *effect.record
	wrongRefund.record = &changedRecord
	changedRecord.refundGas = math.MaxUint64
	_, err = resources.VerifyRecipientRefundAllocation(header, &wrongRefund)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	changedRecord.refundGas = allocation.carrierGas
	_, err = resources.VerifyRecipientRefundAllocation(header, &wrongRefund)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)

	result := &smartContractResult.SmartContractResult{Nonce: w.s.tx.Nonce + 1,
		Value: big.NewInt(0), SndAddr: bytes.Clone(w.s.destination), RcvAddr: bytes.Clone(w.s.sender),
		PrevTxHash: bytes.Clone(w.s.originalHash), OriginalTxHash: bytes.Clone(w.s.originalHash),
		GasPrice: w.s.tx.GasPrice, GasLimit: allocation.resultGas, CallType: vmdata.DirectCall}
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	require.NoError(t, err)
	data, err := bindDirectFTTerminalResult(w.s.codec, effect, directFTSettlementResult,
		SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round},
		result, allocation.limits)
	require.NoError(t, err)
	result.Data = data
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 0}
	require.NoError(t, resources.VerifyRecipientSettlementResult(header, effect, allocation, output, result))
	malformedSettlement := *result
	malformedSettlement.Data = []byte("synthetic malformed terminal")
	require.Error(t, resources.VerifyRecipientSettlementResult(header, effect, allocation, output, &malformedSettlement),
		"a terminal without the canonical bound record cannot settle the recipient")
	refund := *result
	refund.Nonce = w.s.tx.Nonce
	refund.GasLimit = refundAllocation.resultGas
	refund.Data = []byte("@757365724572726f72")
	refundData, err := bindDirectFTTerminalResult(w.s.codec, effect, directFTRefundResult,
		SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round},
		&refund, refundAllocation.limits)
	require.NoError(t, err)
	refund.Data = refundData
	failure := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRemaining: 0}
	require.NoError(t, resources.VerifyRecipientRefundResult(header, effect, refundAllocation, failure, &refund))
	failure.ReturnCode = vmcommon.Ok
	require.Error(t, resources.VerifyRecipientRefundResult(header, effect, refundAllocation, failure, &refund))
	failure.ReturnCode = vmcommon.UserError
	wrongRefundGas := refund
	wrongRefundGas.GasLimit--
	require.Error(t, resources.VerifyRecipientRefundResult(header, effect, refundAllocation, failure, &wrongRefundGas))
	wrongBeneficiary := refund
	terminal, err := decodeDirectFTTerminal(w.s.codec, refund.Data, refundAllocation.limits)
	require.NoError(t, err)
	terminal.refundTo = bytes.Repeat([]byte{0x42}, len(terminal.refundTo))
	wrongBeneficiary.Data, err = encodeDirectFTTerminal(w.s.codec, terminal, refundAllocation.limits)
	require.NoError(t, err)
	require.Error(t, resources.VerifyRecipientRefundResult(header, effect, refundAllocation, failure, &wrongBeneficiary))
	require.Error(t, resources.VerifyRecipientSettlementResult(header, effect, allocation, failure, &refund))

	wrongGas := *result
	wrongGas.GasLimit--
	require.Error(t, resources.VerifyRecipientSettlementResult(header, effect, allocation, output, &wrongGas))
	wrong := *effect
	wrong.funding = nil
	_, err = resources.VerifyRecipientSettlementAllocation(header, &wrong)
	require.Error(t, err)
	_, err = resources.VerifyRecipientRefundAllocation(header, &wrong)
	require.Error(t, err)
	wrong = *effect
	wrong.funding = &recipientSourceItem{membership: effect.funding.membership,
		account: bytes.Clone(effect.funding.account), key: bytes.Clone(effect.funding.key),
		record: bytes.Clone(effect.funding.record)}
	wrong.funding.record = wrong.funding.record[:len(wrong.funding.record)-1]
	_, err = resources.VerifyRecipientSettlementAllocation(header, &wrong)
	require.Error(t, err)
}

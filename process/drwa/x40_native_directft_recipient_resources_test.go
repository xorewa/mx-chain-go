package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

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

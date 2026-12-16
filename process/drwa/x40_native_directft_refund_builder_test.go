package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY fault owner: each refusal keeps the real resource allocation as
// its starting point and changes one supplier answer at the builder boundary.
type x58RefundResourceFault struct {
	nativeDirectFTRecipientResourceOwner
	allocationErr, resultErr    error
	shrinkCarrier, mutateResult bool
}

func (f *x58RefundResourceFault) VerifyRecipientRefundAllocation(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error) {
	if f.allocationErr != nil {
		return nativeDirectFTRecipientAllocation{}, f.allocationErr
	}
	a, err := f.nativeDirectFTRecipientResourceOwner.VerifyRecipientRefundAllocation(header, effect)
	if err == nil && f.shrinkCarrier {
		a.carrierGas--
	}
	return a, err
}

func (f *x58RefundResourceFault) VerifyRecipientRefundResult(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding, allocation nativeDirectFTRecipientAllocation,
	output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
	if f.resultErr != nil {
		return f.resultErr
	}
	err := f.nativeDirectFTRecipientResourceOwner.VerifyRecipientRefundResult(header, effect, allocation, output, result)
	if err == nil && f.mutateResult {
		result.Data[0] ^= 1
	}
	return err
}

// TEST ONLY: the baseline is a shaped specimen. The builder under test must
// bind its exact bytes and cannot claim the V2 failure producer or publication.
func TestC2JNativeDirectFTRefundBuilder(t *testing.T) {
	w := newClaudeCovRecipientWorld(t)
	effect := w.s.decoded(t)
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: w.owner.args.Setup, Funding: w.s.funding, Source: w.owner.args.Source,
		DataBytes: 512, BaselineBytes: 64})
	require.NoError(t, err)
	w.owner.args.RecipientResources = resources
	header := w.w.setup.context
	selected := nativeValueOriginal{header: header}
	baseline := &smartContractResult.SmartContractResult{Nonce: w.s.tx.Nonce,
		Value: big.NewInt(0), SndAddr: bytes.Clone(w.s.destination), RcvAddr: bytes.Clone(w.s.sender),
		PrevTxHash: bytes.Clone(w.s.originalHash), OriginalTxHash: bytes.Clone(w.s.originalHash),
		GasPrice: w.s.tx.GasPrice, GasLimit: 290, CallType: vmdata.DirectCall,
		Data: []byte("ESDTTransfer@746f6b656e@04@757365724572726f72")}
	before, err := w.owner.args.Source.ProtoMarshalizer.Marshal(baseline)
	require.NoError(t, err)
	failure := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRemaining: 0}
	result, gas, err := w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, baseline, 590)
	require.NoError(t, err)
	require.EqualValues(t, 300, gas)
	require.Equal(t, baseline.ReturnMessage, result.ReturnMessage)
	require.Equal(t, baseline.GasLimit, result.GasLimit)
	require.Equal(t, baseline.Value, result.Value)
	require.NotEqual(t, baseline.Data, result.Data)
	terminal, err := decodeDirectFTTerminal(w.s.codec, result.Data, directFTTerminalLimits{dataBytes: 512, baselineBytes: 64})
	require.NoError(t, err)
	require.Equal(t, directFTRefundResult, terminal.kind)
	require.Equal(t, baseline.Data, terminal.baseline)
	require.Equal(t, w.s.sender, terminal.refundTo)
	after, err := w.owner.args.Source.ProtoMarshalizer.Marshal(baseline)
	require.NoError(t, err)
	require.Equal(t, before, after, "the V2 baseline must stay untouched")
	refuse := func(input nativeValueOriginal, candidate *smartContractResult.SmartContractResult, want error) {
		root, rootErr := w.w.db.RootHash()
		require.NoError(t, rootErr)
		journal := w.w.db.JournalLen()
		_, _, readErr := w.owner.bindNativeDirectFTRecipientRefund(input, effect, failure, candidate, 590)
		require.ErrorIs(t, readErr, want)
		afterRoot, rootErr := w.w.db.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, afterRoot)
		require.Equal(t, journal, w.w.db.JournalLen())
	}
	shard, _, nonce, round, err := header.ExecutionCoordinates()
	require.NoError(t, err)
	clock := qualHeaderTimeOwner(t)
	foreignHeader, err := clock.Begin(&block.HeaderV3{ShardID: effect.record.origin.Shard,
		Epoch: 10, Nonce: nonce, Round: round, TimestampMs: 20, ChainID: []byte("synthetic")})
	require.NoError(t, err)
	defer clock.End(foreignHeader)
	require.NotEqual(t, shard, effect.record.origin.Shard)
	foreign := selected
	foreign.header = foreignHeader
	refuse(foreign, baseline, vm.ErrDRWAExecution)
	w.owner.args.RecipientResources = &x58RefundResourceFault{nativeDirectFTRecipientResourceOwner: resources,
		allocationErr: errValueEffectCompletion}
	refuse(selected, baseline, errValueEffectCompletion)
	w.owner.args.RecipientResources = &x58RefundResourceFault{nativeDirectFTRecipientResourceOwner: resources,
		shrinkCarrier: true}
	refuse(selected, baseline, ErrCarrierUnderfunded)
	w.owner.args.RecipientResources = resources
	oversized := *baseline
	oversized.Data = bytes.Repeat([]byte{'x'}, 65)
	refuse(selected, &oversized, errValueEffectCompletion)
	w.owner.args.RecipientResources = &x58RefundResourceFault{nativeDirectFTRecipientResourceOwner: resources,
		resultErr: errValueEffectCompletion}
	refuse(selected, baseline, errValueEffectCompletion)
	w.owner.args.RecipientResources = &x58RefundResourceFault{nativeDirectFTRecipientResourceOwner: resources,
		mutateResult: true}
	refuse(selected, baseline, errValueEffectCompletion)
	w.owner.args.RecipientResources = resources

	bad := *baseline
	bad.GasLimit--
	_, _, err = w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, &bad, 590)
	require.Error(t, err)
	_, _, err = w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, baseline, 589)
	require.Error(t, err)
	failure.ReturnCode = vmcommon.Ok
	_, _, err = w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, baseline, 590)
	require.Error(t, err)
}

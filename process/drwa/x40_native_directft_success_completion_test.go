package drwa

import (
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The source member/result fixture is synthetic; the host, retained funding,
// accumulator and receipt transition are the installed owners. The refund
// path and V2 result caller remain separate obligations of full U13.
func TestC2JNativeDirectFTSuccessCompletionHost(t *testing.T) {
	r := newClaudeDirectFTRetained(t)
	w := r.w
	result := r.result(t, directFTSettlementResult)
	result.GasLimit = w.price.Success + w.price.Completion
	membership := r.membership(t, result)
	original := &nativeTx.Transaction{}
	require.NoError(t, w.source.ProtoMarshalizer.Unmarshal(original, r.original))
	owner := r.owner()
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	host, err := owner.newNativeDirectFTSuccessCompletionHost(boundary, w.ctx, membership, r.record, original, r.limits)
	require.NoError(t, err)
	raw, err := w.source.ProtoMarshalizer.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, host.Verify(r.identity, raw))
	require.Error(t, host.Verify(r.identity, []byte("not the canonical result")))
	// Each refusal below is on the installed host and leaves its retained
	// receipt and effect untouched.
	before, journal := qualSP224State(t, w.store)
	result.GasLimit++
	require.Error(t, host.Verify(r.identity, raw))
	result.GasLimit--
	originalHash := r.record.roles.OriginalHash
	r.record.roles.OriginalHash = []byte("wrong original hash")
	require.Error(t, host.Verify(r.identity, raw))
	r.record.roles.OriginalHash = originalHash
	oldDestination := membership.destination
	membership.destination.Shard = r.record.origin.Shard
	require.Error(t, host.Verify(r.identity, raw))
	membership.destination = oldDestination
	oldHeader := host.header
	host.header = nil
	require.Error(t, host.Verify(r.identity, raw))
	host.header = oldHeader
	oldConsumerHash := membership.member.consumerHash
	membership.member.consumerHash = []byte("wrong consumer")
	require.Error(t, host.Verify(r.identity, raw))
	membership.member.consumerHash = oldConsumerHash
	oldPayer := r.record.roles.FeePayer
	r.record.roles.FeePayer = []byte("wrong payer")
	opened, openErr := host.Open(r.identity)
	require.Error(t, openErr)
	require.False(t, opened)
	r.record.roles.FeePayer = oldPayer
	opened, openErr = host.Open(valueEffectIdentity{})
	require.Error(t, openErr)
	require.False(t, opened)
	out, applyErr := host.Apply(r.identity, raw, 0)
	require.Nil(t, out)
	require.Error(t, applyErr)
	out, applyErr = host.Apply(r.identity, []byte("wrong evidence"), w.price.Completion)
	require.Nil(t, out)
	require.Error(t, applyErr)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
	_, err = owner.newNativeDirectFTSuccessCompletionHost(boundary, w.ctx, membership, r.record, original,
		directFTTerminalLimits{})
	require.Error(t, err)
	oldLimits := w.funding.args.Limits
	w.funding.args.Limits.Records = 0
	_, err = owner.newNativeDirectFTSuccessCompletionHost(boundary, w.ctx, membership, r.record, original, r.limits)
	require.Error(t, err)
	w.funding.args.Limits = oldLimits
	r.inOperation(t, func(op *rollbackOperation) {
		out, e := owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, 0)
		require.Nil(t, out)
		require.Error(t, e)
		oldData := membership.result.Data
		membership.result.Data = []byte("not a settlement result")
		out, e = owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, w.price.Completion)
		require.Nil(t, out)
		require.Error(t, e)
		membership.result.Data = oldData
		out, e = owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			0, r.limits, w.price.Completion)
		require.Nil(t, out)
		require.Error(t, e)
		w.funding.args.Limits.Records = 0
		out, e = owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, w.price.Completion)
		require.Nil(t, out)
		require.Error(t, e)
		w.funding.args.Limits = oldLimits
	})
	after, at = qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
	r.record.priceIdentity[0] ^= 1
	require.Error(t, host.Verify(r.identity, raw), "a different retained price must not close the effect")
	r.record.priceIdentity[0] ^= 1
	open, err := host.Open(r.identity)
	require.NoError(t, err)
	require.True(t, open)
	var output *vmcommon.VMOutput
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var e error
		output, e = owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, w.price.Completion)
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.True(t, r.receipt(t).Completed)
	require.Equal(t, SourceReceiptSettled, r.receipt(t).Outcome)
	opened, openErr = host.Open(r.identity)
	require.NoError(t, openErr)
	require.False(t, opened)
	host.applied = true
	opened, openErr = host.Open(r.identity)
	require.Error(t, openErr)
	require.False(t, opened)
	host.applied = false
	out, applyErr = host.Apply(r.identity, raw, w.price.Completion)
	require.Nil(t, out)
	require.Error(t, applyErr, "a completed receipt cannot be applied twice")
	retained, err := w.funding.Read(directFTKind, r.identity.effect)
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, retained.Phase)
	count, _, err := w.effects.Read(w.token)
	require.NoError(t, err)
	require.Zero(t, count)

	before, journal = qualSP224State(t, w.store)
	again, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	err = again.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, w.price.Completion)
		require.Nil(t, out)
		return nil, e
	})
	require.NoError(t, err)
	after, at = qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
}

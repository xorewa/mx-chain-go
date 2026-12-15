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
	retained, err := w.funding.Read(directFTKind, r.identity.effect)
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, retained.Phase)
	count, _, err := w.effects.Read(w.token)
	require.NoError(t, err)
	require.Zero(t, count)

	before, journal := qualSP224State(t, w.store)
	again, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	err = again.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership, claudeDirectFTLimits,
			len(r.original), r.limits, w.price.Completion)
		require.Nil(t, out)
		return nil, e
	})
	require.NoError(t, err)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
}

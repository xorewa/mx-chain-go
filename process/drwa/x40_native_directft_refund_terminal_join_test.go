package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC source-side return join. A valid signed original is debited and
// committed. The later full-return membership is shaped; its source credit,
// protected position, completion, funding close and fee observation are the
// real owners. This does not claim an imported canonical destination result.
func TestC2JO251PaidContinuationRefundWithSyntheticMembership(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	feeOwner, ok := fee.(interface {
		ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
	})
	require.True(t, ok)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
	})
	w, owner, _ := x25DirectFTSourceFromWorld(t, w)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: &x40SourceReadinessSpecimen{}, RecordBytes: claudeDirectFTLimits.recordBytes,
		AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+1590, sourceInput.GasProvided)
	originalOutput, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, originalOutput.ReturnCode)
	require.Zero(t, x25SourceBalance(t, w).Sign())
	require.NoError(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, originalOutput, 590))
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err)

	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	original, err := w.source.ProtoMarshalizer.Marshal(w.tx)
	require.NoError(t, err)
	_, epoch, nonce, round, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	r := &claudeDirectFTRetained{w: w, record: record, identity: record.identity,
		raw: raw, original: original, limits: claudeDirectFTTerminalLimits,
		executed: &block.HeaderV3{ShardID: w.source.Coordinator.ComputeId(w.destination),
			Epoch: epoch, Nonce: nonce, Round: round}}
	r.storage = r.store(func(key []byte, at uint32) ([]byte, error) {
		if !bytes.Equal(key, w.facts.OriginalHash) || at != record.origin.Epoch {
			return nil, errValueEffectCompletion
		}
		return bytes.Clone(original), nil
	})
	owner.args.OriginalStorage = r.storage
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &x40RefundPositionBounds{}
	owner.args.Current = current
	w.c.w.lifecycle(w.binding.epoch, "WIND_DOWN")
	w.c.w.activation("WindDownDeny")
	x40AdvanceRestrictedRefundSource(t, w)
	w.c.n.imp.holderPrior.codec.state.accounts = w.setup.args.Accounts
	w.setup.args.Dependencies.current.codec.state.accounts = w.setup.args.Accounts
	result := r.result(t, directFTRefundResult)
	terminal, err := decodeDirectFTTerminal(w.codec, result.Data, r.limits)
	require.NoError(t, err)
	terminal.baseline = []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(w.token) +
		"@" + hex.EncodeToString(w.quantity.Bytes()) + "@757365724572726f72")
	result.Data, err = encodeDirectFTTerminal(w.codec, terminal, r.limits)
	require.NoError(t, err)
	result.GasLimit = price.Refund + price.Completion
	membership := r.membership(t, result)
	_, activeHeader, _, err := w.c.n.imp.executingBlock()
	require.NoError(t, err)
	consumer := &block.HeaderV3{}
	require.NoError(t, consumer.Unmarshal(activeHeader))
	membership.member.projection.consumerHeader = consumer
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true}
	var economics *NativeDirectFTTerminalEconomics
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		completed, e := owner.completeNativeDirectFTSourceRefund(op, w.ctx, membership,
			claudeDirectFTLimits, len(original), r.limits, price.Completion)
		if e != nil || completed == nil {
			return nil, e
		}
		receipts, e := newSourceReceiptRecords(w.codec, w.funding.args.Limits, boundary)
		if e != nil {
			return nil, e
		}
		economics, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx,
			result, membership.member.memberHash, membership.destination,
			func(tx *nativeTx.Transaction, sourceEpoch uint32, destination, terminalGas, refund uint64) (*big.Int, *big.Int, error) {
				if !bytes.Equal(tx.SndAddr, payer) || destination != 300 || terminalGas != 290 || refund != 0 {
					return nil, nil, errValueEffectCompletion
				}
				return feeOwner.ComputeFeeForProcessingInEpoch(tx, terminalGas, sourceEpoch),
					feeOwner.ComputeFeeForProcessingInEpoch(tx, refund, sourceEpoch), nil
			})
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{completed}, nil
	})
	require.NoError(t, err)
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err)
	require.Zero(t, x25SourceBalance(t, w).Cmp(w.quantity))
	positionKey, err := w.setup.records.outerKey(positionTrackingPrefix, w.token)
	require.NoError(t, err)
	position, err := w.setup.records.decodePositionRecord(w.systemValue(t, positionKey))
	require.NoError(t, err)
	require.Zero(t, position.quantity.Cmp(w.quantity))
	require.Equal(t, SourceReceiptReturned, r.receipt(t).Outcome)
	require.True(t, r.receipt(t).GasFinal && r.receipt(t).RefundKnown)
	require.EqualValues(t, 0, economics.RefundGas)
	require.Equal(t, membership.member.memberHash, r.receipt(t).TerminalHash)
	t.Logf("X40_Q01_SOURCE_RETURN construction_gas_limit=%d built_in=%d retained_leg=%d terminal=%d refund=%d",
		w.tx.GasLimit, builtInCost, 590, result.GasLimit, economics.RefundGas)
}

package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — the original is executed through the real AccountsDB, native
// ESDT debit and protected position writer. The result membership is tested
// separately; this checks only the exact-token source refund credit owner.
type x40RefundPositionBounds struct{}

func (*x40RefundPositionBounds) IsInterfaceNil() bool { return false }
func (*x40RefundPositionBounds) DirectPositionBounds(*HeaderTimeContext, HolderAppliedPlaneBinding) (int, int, *core.TrieNodeVersion, error) {
	version := core.NotSpecified
	return 1, 1, &version, nil
}

// The restricted activation is executed as the parent of a later source
// result block. Mutating it inside the original block leaves its retained
// predecessor root stale and must be refused by the native holder reader.
func x40AdvanceRestrictedRefundSource(t *testing.T, w *claudeDirectFTSourceWorld) {
	t.Helper()
	_, activeRaw, _, err := w.c.n.imp.executingBlock()
	require.NoError(t, err)
	active := &block.HeaderV3{}
	require.NoError(t, active.Unmarshal(activeRaw))
	w.c.clock.End(w.ctx)
	w.c.n.commit(active)
	w.ctx = w.c.open(w.c.n.next(false))
	t.Cleanup(func() { w.c.clock.End(w.ctx) })
}

func TestC2JNativeDirectFTSourceRefundCreditsDebitedHolder(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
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
		Continuation: &x40SourceReadinessSpecimen{},
		RecordBytes:  claudeDirectFTLimits.recordBytes, AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	before := new(big.Int).Set(x25SourceBalance(t, w))
	require.Equal(t, 0, before.Cmp(w.quantity))
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+1590, sourceInput.GasProvided)
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, x25SourceBalance(t, w).Sign())
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err, "the original source block commits before its later return")

	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &x40RefundPositionBounds{}
	owner.args.Current = current
	require.EqualValues(t, 200000, owner.args.GasSchedule.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer],
		"the source return must work under the installed schedule, without reducing the built-in cost")

	// No positive holder eligibility is consulted for the already-debited
	// original. A restricted current activation must still permit its refund.
	w.c.w.lifecycle(w.binding.epoch, "WIND_DOWN")
	w.c.w.activation("WindDownDeny")
	x40AdvanceRestrictedRefundSource(t, w)
	w.c.n.imp.holderPrior.codec.state.accounts = w.setup.args.Accounts
	w.setup.args.Dependencies.current.codec.state.accounts = w.setup.args.Accounts
	_, err = current.CurrentDirectRefundPositionBinding(w.ctx, w.token)
	require.NoError(t, err, "the restricted current binding still permits a truthful original return")
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true}
	resultHash := w.codec.hasher.Compute("synthetic canonical return digest")
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		refunded, applyErr := owner.creditNativeDirectFTSourceRefund(op, w.ctx, record, resultHash)
		if applyErr != nil {
			return nil, applyErr
		}
		return []*vmcommon.VMOutput{refunded}, nil
	})
	require.NoError(t, err)
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err)
	require.Equal(t, 0, x25SourceBalance(t, w).Cmp(before))
	positionKey, err := w.setup.records.outerKey(positionTrackingPrefix, w.token)
	require.NoError(t, err)
	position, err := w.setup.records.decodePositionRecord(w.systemValue(t, positionKey))
	require.NoError(t, err)
	require.Equal(t, 0, position.quantity.Cmp(before))
	_, ok := w.setup.args.Accounts.(*state.AccountsDB)
	require.True(t, ok)
}

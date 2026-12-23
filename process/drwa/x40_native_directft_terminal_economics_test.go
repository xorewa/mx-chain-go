package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC component check. The terminal membership and V2 fee owner are
// deliberately outside this test; it proves the existing-account credit and
// final gas receipt that their authenticated caller must obtain together.
func TestC2JNativeDirectFTTerminalEconomicRefund(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	nativeFee, ok := fee.(interface {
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
		Continuation: &x40SourceReadinessSpecimen{},
		RecordBytes:  claudeDirectFTLimits.recordBytes, AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+1590, sourceInput.GasProvided)
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, 590, w.facts.OriginalHash))
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err, "the original source block commits before its terminal result")
	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	account, err := w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	before := new(big.Int).Set(account.(state.UserAccountHandler).GetBalance())
	boundary, err := NewRollbackContainment(w.setup.args.Accounts)
	require.NoError(t, err)
	receipts, err := newSourceReceiptRecords(w.codec, w.funding.args.Limits, boundary)
	require.NoError(t, err)
	hash := w.codec.hasher.Compute("synthetic terminal result")
	target := SourceReceiptCoordinates{Shard: w.source.Coordinator.ComputeId(w.destination), Epoch: 1, Nonce: 2, Round: 2}
	quoteGood := func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error) {
		return big.NewInt(1), big.NewInt(1), nil
	}
	// The final credit must refuse a missing or ill-typed local payer without
	// changing the original owner account or its protected journal.
	for _, nilAccount := range []bool{false, true} {
		fault := &x58MissingSystemAccount{AccountsAdapter: w.setup.args.Accounts, nilAccount: nilAccount}
		faultBoundary := &RollbackContainment{stores: []state.AccountsAdapter{fault}, nativeOwned: true}
		selectedAccounts := owner.args.Setup.args.Accounts
		owner.args.Setup.args.Accounts = fault
		faultErr := faultBoundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			result := &smartContractResult.SmartContractResult{Data: []byte(directFTSettlementResult), GasLimit: 270}
			_, e := owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx, result, hash, target, quoteGood)
			return nil, e
		})
		owner.args.Setup.args.Accounts = selectedAccounts
		require.Error(t, faultErr)
	}
	var observed *NativeDirectFTTerminalEconomics
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		current, e := receipts.readLocal(w.facts.OriginalHash)
		if e != nil {
			return nil, e
		}
		next := *current
		next.Completed, next.Outcome = true, SourceReceiptSettled
		if e = receipts.write(op, next); e != nil {
			return nil, e
		}
		result := &smartContractResult.SmartContractResult{Data: []byte(directFTSettlementResult), GasLimit: 270}
		_, e = owner.settleNativeDirectFTTerminalEconomics(nil, receipts, record, w.tx, result, hash, target, quoteGood)
		require.Error(t, e)
		noGas := *result
		noGas.GasLimit = 0
		_, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx, &noGas, hash, target, quoteGood)
		require.Error(t, e)
		wrongPartition := *result
		wrongPartition.Data = []byte(directFTRefundResult)
		_, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx, &wrongPartition, hash, target, quoteGood)
		require.Error(t, e)
		_, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx, result, hash, target,
			func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error) {
				return nil, nil, errors.New("synthetic tariff unavailable")
			})
		require.Error(t, e)
		observed, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx, result, hash, target,
			func(original *nativeTx.Transaction, epoch uint32, destination, terminal, refund uint64) (*big.Int, *big.Int, error) {
				require.Same(t, w.tx, original)
				require.EqualValues(t, 300, destination)
				require.EqualValues(t, 270, terminal)
				require.EqualValues(t, 20, refund)
				return nativeFee.ComputeFeeForProcessingInEpoch(original, terminal, epoch),
					nativeFee.ComputeFeeForProcessingInEpoch(original, refund, epoch), nil
			})
		return nil, e
	})
	require.NoError(t, err)
	require.EqualValues(t, 20, observed.RefundGas)
	t.Logf("X40_Q01_COMPONENT_ECONOMICS charged_gas=%d refund_gas=%d terminal_fee_atomic=%s refund_atomic=%s",
		observed.ChargedGas, observed.RefundGas, observed.FeeAtomic, observed.RefundAtomic)
	account, err = w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Equal(t, 0, account.(state.UserAccountHandler).GetBalance().Cmp(new(big.Int).Add(before, observed.RefundAtomic)))
	final, err := receipts.readLocal(w.facts.OriginalHash)
	require.NoError(t, err)
	require.True(t, final.Completed && final.SourceFeeKnown && final.GasFinal && final.RefundKnown)
	require.Equal(t, w.tx.GasLimit-20, final.ChargedGas)
	require.EqualValues(t, 20, final.RefundedGas)
	require.Equal(t, payer, final.RefundBeneficiary)
	require.Equal(t, hash, final.TerminalHash)
	require.Equal(t, target, final.Target)
	_, _, err = boundary.Commit()
	require.NoError(t, err, "the first terminal credit must persist before duplicate delivery")
	// The final receipt is an idempotence boundary: the same return cannot
	// credit the beneficiary twice or replace the measured gas disposition.
	second, err := NewRollbackContainment(w.setup.args.Accounts)
	require.NoError(t, err)
	secondReceipts, err := newSourceReceiptRecords(w.codec, w.funding.args.Limits, second)
	require.NoError(t, err)
	err = second.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		result := &smartContractResult.SmartContractResult{Data: []byte(directFTSettlementResult), GasLimit: 270}
		_, e := owner.settleNativeDirectFTTerminalEconomics(op, secondReceipts, record, w.tx, result, hash, target,
			func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error) {
				return nativeFee.ComputeFeeForProcessingInEpoch(w.tx, 270, record.origin.Epoch),
					nativeFee.ComputeFeeForProcessingInEpoch(w.tx, 20, record.origin.Epoch), nil
			})
		return nil, e
	})
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	account, err = w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Equal(t, 0, account.(state.UserAccountHandler).GetBalance().Cmp(new(big.Int).Add(before, observed.RefundAtomic)))
}

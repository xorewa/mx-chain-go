package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58MissingSystemAccount struct {
	state.AccountsAdapter
	nilAccount bool
}

func (s *x58MissingSystemAccount) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	if s.nilAccount {
		return nil, nil
	}
	return nil, errors.New("synthetic system account unavailable")
}

// SYNTHETIC — exact Q01 r4 payer and tariff, real AccountsDB and native ESDT
// debit. This component records the source fee handoff only; it does not
// claim a canonical destination result or a full-route R2 gas bound.
func TestC2JNativeDirectFTSourceEconomicReservation(t *testing.T) {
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
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+1590, sourceInput.GasProvided)
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.EqualValues(t, 1590, output.GasRemaining)
	leg, err := owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.NoError(t, err)
	require.EqualValues(t, 590, leg)
	beforeRefusalRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	beforeRefusalJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	_, err = (*NativeDirectHolderOwner)(nil).NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	selectedSource := owner.args.DirectSource
	owner.args.DirectSource = nil
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	owner.args.DirectSource = selectedSource
	wrongTx := *w.tx
	wrongTx.RcvAddr = w.tx.SndAddr
	_, err = owner.NativeDirectFTSourceRetainedGas(&wrongTx, w.auth, output)
	require.Error(t, err)
	wrongOutput := *output
	wrongOutput.GasRemaining--
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, &wrongOutput)
	require.Error(t, err)
	selectedRecordBytes := carrier.args.RecordBytes
	carrier.args.RecordBytes = 1
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	carrier.args.RecordBytes = selectedRecordBytes
	selectedAccounts := w.codec.state.accounts
	w.codec.state.accounts = &x58MissingSystemAccount{AccountsAdapter: selectedAccounts}
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	w.codec.state.accounts = selectedAccounts
	carrierCurrent := w.c.a.inputs().nativeCurrent
	selectedDomainSource := carrierCurrent.domainSource
	carrierCurrent.domainSource = nil
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	carrierCurrent.domainSource = selectedDomainSource
	afterRefusalRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeRefusalRoot, afterRefusalRoot)
	require.Equal(t, beforeRefusalJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	system, err := owner.args.Setup.codec.state.systemAccount()
	require.NoError(t, err)
	sourceKey, err := directFTSourceRecordKey(owner.args.Setup.codec, w.auth.Snapshot().OriginalHash)
	require.NoError(t, err)
	sourceRaw, _, err := system.RetrieveValue(sourceKey)
	require.NoError(t, err)
	require.NotEmpty(t, sourceRaw)
	require.NoError(t, system.SaveKeyValue(sourceKey, nil))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	missingRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	missingJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	afterMissingRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, missingRoot, afterMissingRoot)
	require.Equal(t, missingJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	require.NoError(t, system.SaveKeyValue(sourceKey, sourceRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	afterRefusalRoot, err = w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeRefusalRoot, afterRefusalRoot)
	require.Error(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg+1))
	selectedLimits := owner.args.ValueFunding.args.Limits
	owner.args.ValueFunding.args.Limits.Records = 0
	require.Error(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg),
		"an invalid retained receipt budget cannot mark the native source fee")
	owner.args.ValueFunding.args.Limits = selectedLimits
	require.NoError(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg))
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err, "the debit and fee marker must be committed before their evidence is read")
	receipts, err := newSourceReceiptRecords(w.codec, w.funding.args.Limits,
		&RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true})
	require.NoError(t, err)
	receipt, err := receipts.readLocal(w.facts.OriginalHash)
	require.NoError(t, err)
	require.True(t, receipt.SourceFeeKnown)
	require.False(t, receipt.Completed || receipt.GasFinal || receipt.RefundKnown)
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid, "the source fee cannot be marked twice")
}

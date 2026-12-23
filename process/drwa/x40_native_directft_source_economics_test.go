package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58MissingSystemAccount struct {
	state.AccountsAdapter
	nilAccount bool
}

var errX58SystemAccountUnavailable = errors.New("synthetic system account unavailable")
var errX58SourceRecordUnavailable = errors.New("synthetic retained source record unavailable")
var errX58SourceRecordWrite = errors.New("synthetic retained source write unavailable")

type x58SourceRecordReadFault struct {
	state.UserAccountHandler
	failKey   []byte
	failAfter int
	reads     *int
	writeKey  []byte
}

func (a *x58SourceRecordReadFault) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.failKey) {
		*a.reads = *a.reads + 1
		if *a.reads > a.failAfter {
			return nil, 0, errX58SourceRecordUnavailable
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func (a *x58SourceRecordReadFault) SaveKeyValue(key, value []byte) error {
	if bytes.Equal(key, a.writeKey) {
		return errX58SourceRecordWrite
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

type x58SourceRecordAccounts struct {
	state.AccountsAdapter
	failKey   []byte
	failAfter int
	reads     int
	writeKey  []byte
}

func (s *x58SourceRecordAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return account, nil
	}
	return &x58SourceRecordReadFault{UserAccountHandler: user, failKey: s.failKey,
		failAfter: s.failAfter, reads: &s.reads, writeKey: s.writeKey}, nil
}

type y09SourceRecordReadFaultAccount struct {
	state.UserAccountHandler
	key []byte
	err error
}

func (a *y09SourceRecordReadFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		return nil, 0, a.err
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

type y09SourceRecordReadFaultAccounts struct {
	state.AccountsAdapter
	key []byte
	err error
}

func (a *y09SourceRecordReadFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &y09SourceRecordReadFaultAccount{UserAccountHandler: account.(state.UserAccountHandler), key: a.key, err: a.err}, nil
}

type x40ReceiptDecodeFault struct {
	marshal.Marshalizer
	raw    []byte
	calls  int
	failAt int
	cause  error
}

func (m *x40ReceiptDecodeFault) Unmarshal(value interface{}, encoded []byte) error {
	if bytes.Equal(encoded, m.raw) {
		m.calls++
		if m.calls == m.failAt {
			return m.cause
		}
	}
	return m.Marshalizer.Unmarshal(value, encoded)
}

func (s *x58MissingSystemAccount) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	if s.nilAccount {
		return nil, nil
	}
	return nil, errX58SystemAccountUnavailable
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
	require.EqualValues(t, 590, output.GasRemaining)
	leg, err := owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.NoError(t, err)
	require.EqualValues(t, 590, leg)
	envelope, err := owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.NoError(t, err)
	_, err = (*NativeDirectHolderOwner)(nil).NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	fields, err := w.codec.unframeBatch(true, envelope, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("DRWA/VALUE_ENVELOPE/experimental1"), fields[0])
	require.Equal(t, directFTU32(1), fields[1])
	require.Equal(t, w.tx.Data, fields[2])
	require.Empty(t, fields[4])
	stored := w.systemValue(t, w.recordKey(t))
	storedFields, err := w.codec.unframeBatch(true, stored, 8)
	require.NoError(t, err)
	require.Equal(t, storedFields[3], fields[3], "the context comes byte-for-byte from the protected source record")
	changedOriginal := *w.tx
	changedOriginal.Data = []byte("synthetic changed payload")
	_, err = owner.NativeDirectFTSourceEnvelope(&changedOriginal, w.auth)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "a changed authenticated original is node-local")
	receiptAccount, err := w.codec.state.systemAccount()
	require.NoError(t, err)
	receiptKey, err := sourceReceiptKey(w.codec, w.auth.Snapshot().OriginalHash)
	require.NoError(t, err)
	receiptRaw, _, err := receiptAccount.RetrieveValue(receiptKey)
	require.NoError(t, err)
	require.NotEmpty(t, receiptRaw)
	originalCodec := w.codec.marshaller
	decodeCause := errors.New("synthetic receipt codec failed")
	for _, tc := range []struct {
		name   string
		failAt int
		call   func() error
	}{
		{name: "retained gas receipt decode", failAt: 1, call: func() error {
			_, readErr := owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
			return readErr
		}},
		{name: "fee marker second receipt read", failAt: 2, call: func() error {
			return owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := &x40ReceiptDecodeFault{Marshalizer: originalCodec, raw: receiptRaw, failAt: tc.failAt, cause: decodeCause}
			w.codec.marshaller = fault
			defer func() { w.codec.marshaller = originalCodec }()
			result := tc.call()
			require.Equal(t, tc.failAt, fault.calls, "the named receipt read must be reached")
			require.ErrorIs(t, result, decodeCause)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(result))
		})
	}
	beforeRefusalRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	beforeRefusalJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	_, err = (*NativeDirectHolderOwner)(nil).NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	selectedSource := owner.args.DirectSource
	owner.args.DirectSource = nil
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "a missing source carrier is node-local")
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
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "invalid local carrier limits cannot become committed-content refusal")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "an invalid retained source record is node-local")
	carrier.args.RecordBytes = selectedRecordBytes
	selectedAccounts := w.codec.state.accounts
	w.codec.state.accounts = &x58MissingSystemAccount{AccountsAdapter: selectedAccounts}
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, errX58SystemAccountUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	require.ErrorIs(t, err, errX58SystemAccountUnavailable, "fee handoff keeps the local read cause")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, errX58SystemAccountUnavailable)
	w.codec.state.accounts = selectedAccounts
	faultAccounts := &x58SourceRecordAccounts{AccountsAdapter: selectedAccounts, failKey: w.recordKey(t)}
	w.codec.state.accounts = faultAccounts
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, errX58SourceRecordUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, errX58SourceRecordUnavailable)
	receiptKey, err = sourceReceiptKey(w.codec, w.facts.OriginalHash)
	require.NoError(t, err)
	faultAccounts.failKey = receiptKey
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, errX58SourceRecordUnavailable)
	faultAccounts = &x58SourceRecordAccounts{AccountsAdapter: selectedAccounts, failKey: receiptKey, failAfter: 1}
	w.codec.state.accounts = faultAccounts
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	require.ErrorIs(t, err, errX58SourceRecordUnavailable, "the second local receipt read fails before fee publication")
	w.codec.state.accounts = selectedAccounts
	beforeNativeWriteRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	beforeNativeWriteJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	writeFaultAccounts := &x58SourceRecordAccounts{AccountsAdapter: selectedAccounts, writeKey: receiptKey}
	w.codec.state.accounts = writeFaultAccounts
	owner.args.Setup.args.Accounts = writeFaultAccounts
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	w.codec.state.accounts = selectedAccounts
	owner.args.Setup.args.Accounts = selectedAccounts
	require.ErrorIs(t, err, errX58SourceRecordWrite)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	afterNativeWriteRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeNativeWriteRoot, afterNativeWriteRoot)
	require.Equal(t, beforeNativeWriteJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	carrierCurrent := w.c.a.inputs().nativeCurrent
	selectedDomainSource := carrierCurrent.domainSource
	carrierCurrent.domainSource = nil
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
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
	selectedAccounts = w.codec.state.accounts
	readFault := errors.New("native direct-FT source record read unavailable")
	w.codec.state.accounts = &y09SourceRecordReadFaultAccounts{AccountsAdapter: selectedAccounts, key: sourceKey, err: readFault}
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, readFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	w.codec.state.accounts = selectedAccounts
	afterRefusalRoot, err = w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeRefusalRoot, afterRefusalRoot)
	require.Equal(t, beforeRefusalJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	require.NoError(t, system.SaveKeyValue(sourceKey, []byte{1}))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, errInvalidRegistrationRecord, "malformed envelope wire keeps its frame decoder cause")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NoError(t, system.SaveKeyValue(sourceKey, sourceRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	require.NoError(t, system.SaveKeyValue(sourceKey, []byte("malformed committed source record")))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, errDirectHolderRoute, "a malformed retained record keeps its decoder cause")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	require.ErrorIs(t, err, errDirectHolderRoute, "fee handoff keeps the retained decoder cause")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NoError(t, system.SaveKeyValue(sourceKey, sourceRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	domain, err := carrier.domain()
	require.NoError(t, err)
	retained, err := decodeDirectFTSourceRecord(w.codec, domain, sourceRaw, carrier.limits())
	require.NoError(t, err)
	binding, err := w.funding.binding(directFTKind, retained.identity.effect)
	require.NoError(t, err)
	fundingKey := append([]byte(carrierFundingPrefix), binding...)
	fundingRaw, _, err := system.RetrieveValue(fundingKey)
	require.NoError(t, err)
	require.NotEmpty(t, fundingRaw)
	require.NoError(t, system.SaveKeyValue(fundingKey, []byte("malformed committed funding record")))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, ErrCarrierFunding, "a malformed retained funding record keeps its decoder cause")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	require.ErrorIs(t, err, ErrCarrierFunding, "fee handoff keeps the retained funding cause")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NoError(t, system.SaveKeyValue(fundingKey, fundingRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	require.NoError(t, system.SaveKeyValue(sourceKey, nil))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	missingRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	missingJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.Error(t, err)
	_, err = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "a missing committed source record is node-local")
	afterMissingRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, missingRoot, afterMissingRoot)
	require.Equal(t, missingJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	require.NoError(t, system.SaveKeyValue(sourceKey, sourceRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	afterRefusalRoot, err = w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeRefusalRoot, afterRefusalRoot)
	retainedReceipt, _, err := system.RetrieveValue(receiptKey)
	require.NoError(t, err)
	pendingReceipt, err := decodeSourceReceipt(w.codec, w.facts.OriginalHash, retainedReceipt)
	require.NoError(t, err)
	require.True(t, pendingReceipt.TerminalSlotReserved)
	unreservedReceipt := *pendingReceipt
	unreservedReceipt.TerminalSlotReserved = false
	unreservedRaw, err := encodeSourceReceipt(w.codec, unreservedReceipt)
	require.NoError(t, err)
	require.NoError(t, system.SaveKeyValue(receiptKey, unreservedRaw))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	beforeWriteRefusalRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	beforeWriteRefusalJournal := w.setup.args.Accounts.(*state.AccountsDB).JournalLen()
	err = owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "an unreserved shared receipt refuses the write without becoming node-local")
	afterWriteRefusalRoot, err := w.setup.args.Accounts.(*state.AccountsDB).RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeWriteRefusalRoot, afterWriteRefusalRoot)
	require.Equal(t, beforeWriteRefusalJournal, w.setup.args.Accounts.(*state.AccountsDB).JournalLen())
	require.Equal(t, unreservedRaw, w.systemValue(t, receiptKey))
	system, err = owner.args.Setup.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, system.SaveKeyValue(receiptKey, retainedReceipt))
	require.NoError(t, w.setup.args.Accounts.SaveAccount(system))
	require.Error(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg+1, w.facts.OriginalHash))
	selectedLimits := owner.args.ValueFunding.args.Limits
	owner.args.ValueFunding.args.Limits.Records = 0
	require.Error(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash),
		"an invalid retained receipt budget cannot mark the native source fee")
	owner.args.ValueFunding.args.Limits = selectedLimits
	require.NoError(t, owner.MarkNativeDirectFTSourceFeePaid(w.tx, w.auth, output, leg, w.facts.OriginalHash))
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err, "the debit and fee marker must be committed before their evidence is read")
	receipts, err := newSourceReceiptRecords(w.codec, w.funding.args.Limits,
		&RollbackContainment{stores: []state.AccountsAdapter{w.setup.args.Accounts}, nativeOwned: true})
	require.NoError(t, err)
	receipt, err := receipts.readLocal(w.facts.OriginalHash)
	require.NoError(t, err)
	require.True(t, receipt.SourceFeeKnown)
	require.Equal(t, w.facts.OriginalHash, receipt.EnvelopeHash)
	zeroHash := *receipt
	zeroHash.EnvelopeHash = make([]byte, w.codec.hasher.Size())
	zeroRaw, err := encodeSourceReceipt(w.codec, zeroHash)
	require.NoError(t, err)
	zeroDecoded, err := decodeSourceReceipt(w.codec, receipt.OriginalHash, zeroRaw)
	require.NoError(t, err)
	require.Equal(t, zeroHash.EnvelopeHash, zeroDecoded.EnvelopeHash,
		"a paid all-zero result hash remains present, not an empty reserved slot")
	require.False(t, sourceReceiptNext(*receipt, *zeroDecoded), "a result hash cannot change to zero")
	conflict := *receipt
	conflict.EnvelopeHash = append([]byte(nil), receipt.EnvelopeHash...)
	conflict.EnvelopeHash[0] ^= 1
	require.False(t, sourceReceiptNext(*receipt, conflict), "the result binding cannot change after fee publication")
	pendingBytes, err := encodeSourceReceipt(w.codec, *receipt)
	require.NoError(t, err)
	unpaid := *receipt
	unpaid.SourceFeeKnown = false
	unpaid.EnvelopeHash = nil
	unpaidBytes, err := encodeSourceReceipt(w.codec, unpaid)
	require.NoError(t, err)
	unpaidFields, err := w.codec.unframeBatch(true, unpaidBytes, 7)
	require.NoError(t, err)
	unpaidFields[6][len(unpaidFields[6])-1] = 1
	corruptUnpaid, err := w.codec.frameBatch(true, unpaidFields...)
	require.NoError(t, err)
	_, err = decodeSourceReceipt(w.codec, receipt.OriginalHash, corruptUnpaid)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid, "an unpaid receipt cannot carry a populated result slot")
	terminal := *receipt
	terminal.Outcome, terminal.Completed = SourceReceiptSettled, true
	terminal.Target = SourceReceiptCoordinates{Shard: receipt.Source.Shard + 1}
	terminal.TerminalHash = append([]byte(nil), receipt.OriginalHash...)
	terminalBytes, err := encodeSourceReceipt(w.codec, terminal)
	require.NoError(t, err)
	require.Len(t, terminalBytes, len(pendingBytes), "the terminal slot is reserved before debit")
	decodedTerminal, err := decodeSourceReceipt(w.codec, receipt.OriginalHash, terminalBytes)
	require.NoError(t, err)
	require.Equal(t, receipt.EnvelopeHash, decodedTerminal.EnvelopeHash)
	require.False(t, receipt.Completed || receipt.GasFinal || receipt.RefundKnown)
	_, err = owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid, "the source fee cannot be marked twice")
}

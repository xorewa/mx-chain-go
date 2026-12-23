package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type c17DirectFTSourceEconomics struct {
	w       *claudeDirectFTSourceWorld
	owner   *NativeDirectHolderOwner
	carrier *NativeDirectFTSourceCarrierOwner
	output  *vmcommon.VMOutput
	leg     uint64
}

// c17DirectFTSourceEconomicsNew is the C2J synthetic source fixture: the
// exact Q01 r4 payer and tariff, a real AccountsDB and the native ESDT debit,
// stopped after the source debit and before the fee handoff.
func c17DirectFTSourceEconomicsNew(t *testing.T) *c17DirectFTSourceEconomics {
	t.Helper()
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
	output, err := owner.executeOriginalDirectFTSource(w.tx, sourceInput, w.selected(), w.auth)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	leg, err := owner.NativeDirectFTSourceRetainedGas(w.tx, w.auth, output)
	require.NoError(t, err)
	return &c17DirectFTSourceEconomics{w: w, owner: owner, carrier: carrier, output: output, leg: leg}
}

func (c *c17DirectFTSourceEconomics) receipt(t *testing.T) *SourceReceipt {
	t.Helper()
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{c.owner.args.Setup.args.Accounts}, nativeOwned: true}
	receipts, err := newSourceReceiptRecords(c.owner.args.Setup.codec, c.owner.args.ValueFunding.args.Limits, boundary)
	require.NoError(t, err)
	r, err := receipts.readLocal(c.w.auth.Snapshot().OriginalHash)
	require.NoError(t, err)
	require.NotNil(t, r)
	return r
}

func (c *c17DirectFTSourceEconomics) putSource(t *testing.T, raw []byte) {
	t.Helper()
	system, err := c.owner.args.Setup.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, system.SaveKeyValue(c.w.recordKey(t), raw))
	require.NoError(t, c.w.setup.args.Accounts.SaveAccount(system))
}

// c17ReceiptWriteFaultAccounts reports err for the one write of key.
type c17ReceiptWriteFaultAccounts struct {
	state.AccountsAdapter
	key []byte
	err error
}

type c17ReceiptWriteFaultAccount struct {
	state.UserAccountHandler
	key []byte
	err error
}

func (a *c17ReceiptWriteFaultAccount) SaveKeyValue(key, value []byte) error {
	if bytes.Equal(key, a.key) {
		return a.err
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

func (a *c17ReceiptWriteFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &c17ReceiptWriteFaultAccount{UserAccountHandler: account.(state.UserAccountHandler), key: a.key, err: a.err}, nil
}

// C17 R58: the fee handoff marks one pending source receipt exactly once.
// A second handoff for the same original is stopped at the retained-gas
// check as this node's receipt fault and leaves the first envelope hash.
func TestC17R58DirectFTSourceFeeHandoffMarksOnce(t *testing.T) {
	c := c17DirectFTSourceEconomicsNew(t)
	first := c.w.codec.hasher.Compute("C17 first envelope")
	require.NoError(t, c.owner.MarkNativeDirectFTSourceFeePaid(c.w.tx, c.w.auth, c.output, c.leg, first))
	marked := c.receipt(t)
	require.True(t, marked.SourceFeeKnown)
	require.Equal(t, first, marked.EnvelopeHash)

	err := c.owner.MarkNativeDirectFTSourceFeePaid(c.w.tx, c.w.auth, c.output, c.leg, c.w.codec.hasher.Compute("C17 second envelope"))
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Contains(t, err.Error(), "NativeDirectFTSourceRetainedGas")
	require.Equal(t, first, c.receipt(t).EnvelopeHash, "the marked receipt keeps its first envelope")
}

// C17 R58: a failed fee-marker write keeps the class of its cause. Pending
// work stays pending, a node-local store fault stays a marked local stop,
// and a retained budget that no longer admits the receipt is this node's
// changed context. None of them marks the receipt.
func TestC17R58DirectFTSourceFeeHandoffWriteFaultKeepsClass(t *testing.T) {
	cause := errors.New("selected receipt write cause")
	for _, tc := range []struct {
		name  string
		err   error
		class vm.DRWAErrorClass
	}{
		{"pending work", vm.DRWAWorkPending(cause), vm.DRWAPending},
		{"node-local store fault", vm.DRWALocalRecordFault("selected receipt store", cause), vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := c17DirectFTSourceEconomicsNew(t)
			receiptKey, err := sourceReceiptKey(c.w.codec, c.w.facts.OriginalHash)
			require.NoError(t, err)
			selected := c.w.codec.state.accounts
			fault := &c17ReceiptWriteFaultAccounts{AccountsAdapter: selected, key: receiptKey, err: tc.err}
			c.w.codec.state.accounts, c.owner.args.Setup.args.Accounts = fault, fault
			err = c.owner.MarkNativeDirectFTSourceFeePaid(c.w.tx, c.w.auth, c.output, c.leg, c.w.facts.OriginalHash)
			c.w.codec.state.accounts, c.owner.args.Setup.args.Accounts = selected, selected
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.True(t, vm.IsDRWAHookFailure(err))
			if tc.class == vm.DRWAPending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			}
			require.False(t, c.receipt(t).SourceFeeKnown)
		})
	}
	t.Run("retained budget refusal", func(t *testing.T) {
		c := c17DirectFTSourceEconomicsNew(t)
		limits := c.owner.args.ValueFunding.args.Limits
		c.owner.args.ValueFunding.args.Limits.RetainedBytes = 1
		err := c.owner.MarkNativeDirectFTSourceFeePaid(c.w.tx, c.w.auth, c.output, c.leg, c.w.facts.OriginalHash)
		c.owner.args.ValueFunding.args.Limits = limits
		require.ErrorIs(t, err, errScopedAdmission)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Contains(t, err.Error(), "DRWA execution context changed")
		require.False(t, c.receipt(t).SourceFeeKnown)
	})
}

// C17 R58: the source envelope is built only from a retained record that
// decodes canonically and binds this original's sender and destination. A
// canonical eight-field frame that is not a source record is the committed
// decoder's deterministic refusal; a valid record of another sender or
// destination is this node's corrupted record and stops locally.
func TestC17R58DirectFTSourceEnvelopeRequiresTheBoundSourceRecord(t *testing.T) {
	c := c17DirectFTSourceEconomicsNew(t)
	envelope, err := c.owner.NativeDirectFTSourceEnvelope(c.w.tx, c.w.auth)
	require.NoError(t, err, "control")
	require.NotEmpty(t, envelope)
	stored := c.w.systemValue(t, c.w.recordKey(t))
	domain, err := c.carrier.domain()
	require.NoError(t, err)
	limits := c.carrier.limits()

	t.Run("an eight-field frame that is not a source record", func(t *testing.T) {
		fields, e := c.w.codec.unframeBatch(true, stored, 8)
		require.NoError(t, e)
		fields[0] = []byte("C17 OTHER SOURCE TAG")
		other, e := c.w.codec.frameBatch(true, fields...)
		require.NoError(t, e)
		c.putSource(t, other)
		defer c.putSource(t, stored)
		_, e = c.owner.NativeDirectFTSourceEnvelope(c.w.tx, c.w.auth)
		require.Same(t, errDirectHolderRoute, e)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
	})
	for name, mutate := range map[string]func(*directFTSourceRecord){
		"another destination": func(r *directFTSourceRecord) { r.destination = bytes.Repeat([]byte{7}, len(c.w.tx.RcvAddr)) },
		"another sender": func(r *directFTSourceRecord) {
			r.roles.Sender = bytes.Repeat([]byte{9}, len(c.w.tx.SndAddr))
			r.roles.FeePayer = bytes.Clone(r.roles.Sender)
		},
	} {
		t.Run(name, func(t *testing.T) {
			record, e := decodeDirectFTSourceRecord(c.w.codec, domain, stored, limits)
			require.NoError(t, e)
			mutate(record)
			bounded, e := boundedDirectFTCodec(c.w.codec, limits)
			require.NoError(t, e)
			other, _, e := encodeDirectFTSourceRecord(bounded, domain, record, limits)
			require.NoError(t, e)
			_, e = decodeDirectFTSourceRecord(c.w.codec, domain, other, limits)
			require.NoError(t, e, "precondition: the other record is itself canonical")
			c.putSource(t, other)
			defer c.putSource(t, stored)
			_, e = c.owner.NativeDirectFTSourceEnvelope(c.w.tx, c.w.auth)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
			require.ErrorIs(t, e, vm.ErrDRWAExecution)
			require.Contains(t, e.Error(), "direct FT source record")
		})
	}
	again, err := c.owner.NativeDirectFTSourceEnvelope(c.w.tx, c.w.auth)
	require.NoError(t, err)
	require.Equal(t, envelope, again, "the restored record yields the same envelope")
}

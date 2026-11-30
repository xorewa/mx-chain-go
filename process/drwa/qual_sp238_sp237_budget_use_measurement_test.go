package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238KeyMeter records, for the owners built over it, whether an operation
// read or wrote the chain-global budget record and how many of its writes
// were to a key that held nothing before (a NEW record).
type sp238KeyMeter struct {
	state.AccountsAdapter
	budgetReads, budgetWrites, newRecords, rewrites int
}

type sp238KeyMeterAccount struct {
	sp232Account
	meter *sp238KeyMeter
}

var sp238BudgetKey = []byte(scopedAdmissionPrefix + "budget")

func (a *sp238KeyMeterAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, sp238BudgetKey) {
		a.meter.budgetReads++
	}
	return a.sp232Account.RetrieveValue(key)
}

func (a *sp238KeyMeterAccount) SaveKeyValue(key, value []byte) error {
	if bytes.Equal(key, sp238BudgetKey) {
		a.meter.budgetWrites++
	} else if old, _, err := a.sp232Account.RetrieveValue(key); err == nil && len(old) == 0 {
		a.meter.newRecords++
	} else {
		a.meter.rewrites++
	}
	return a.sp232Account.SaveKeyValue(key, value)
}

func (m *sp238KeyMeter) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	return &sp238KeyMeterAccount{account.(sp232Account), m}, nil
}

func (m *sp238KeyMeter) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.GetExistingAccount(address))
}

func (m *sp238KeyMeter) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.LoadAccount(address))
}

func (m *sp238KeyMeter) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp238KeyMeterAccount); ok {
		account = wrapped.sp232Account
	}
	return m.AccountsAdapter.SaveAccount(account)
}

type sp238BudgetUse struct{ BudgetReads, BudgetWrites, NewRecords, Rewrites int }

func (m *sp238KeyMeter) measure(t *testing.T, run func() error) sp238BudgetUse {
	t.Helper()
	m.budgetReads, m.budgetWrites, m.newRecords, m.rewrites = 0, 0, 0, 0
	require.NoError(t, run())
	return sp238BudgetUse{m.budgetReads, m.budgetWrites, m.newRecords, m.rewrites}
}

// MEASUREMENT for the question put to the owner on DEFECTS 46: the five
// operations whose work SP2-37's test pins
// (TestQualSP237LifecycleSealCarrierWorkMeasured, the same world and the same
// steps, that test untouched) - does each consult the chain-global budget
// record, and does it write a NEW record (the only case in which the
// per-epoch rate is consulted today)? It decides whether a second budget
// record read "only where the rate can refuse" would move any of those
// pinned counts.
func TestQualSP238MEASUREMENTWhichOfTheSealCarriersFiveOperationsConsultTheBudget(t *testing.T) {
	w := sp237New(t)
	ready, sealed := w.ready(), w.sealed()
	require.NoError(t, w.life.phases.create(ready))
	for _, s := range w.shards {
		w.produce(ready, s)
		require.NoError(t, w.acknowledge(ready, s))
	}
	require.NoError(t, w.life.phases.complete(ready))
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	require.NoError(t, w.life.phases.create(sealed))
	binding := w.binding(sealed)
	token := []byte(sp237Token)

	meta := &sp238KeyMeter{AccountsAdapter: w.f.x.f.store}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: w.block, Prices: &sp237Prices{CarrierPrice{Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: 30}},
		Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	gate, _ := sp226Gate(t, meta)
	origin, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Funding: funding, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)

	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		output := &vmcommon.VMOutput{}
		_, e := origin.Replicate(output, token, 1, "SETUP_SEALED", binding, 1<<20)
		legs = sp232Transfers(output)
		return e
	})
	require.Len(t, legs, 3)

	s := w.shards[1]
	shard := &sp238KeyMeter{AccountsAdapter: s.store}
	shardGate, _ := sp226Gate(t, shard)
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: shard, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: s.f.reader.accounts.args.Hasher, Shard: 1, Shards: 3, RecordBytes: 4096, Dependencies: shardGate})
	require.NoError(t, err)
	// Fixture completion (owner decision 105) for the setup half's rule that
	// a shard applies the setup seal only over local state its setup owner
	// attests ("no source, no seal"): the stub source of SP2-37's own
	// work-measure test, as that test gives it.
	require.NoError(t, seal.SetSetupReadiness(&sp237Readiness{}))
	var answer *vmcommon.VMOutput
	destination := shard.measure(t, func() error {
		var e error
		answer, e = seal.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(1), legs[1], "seal result hash"))
		return e
	})
	repeat := shard.measure(t, func() error {
		_, e := seal.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(1), legs[1], "seal result hash"))
		return e
	})
	callback := sp237Callback(1, answer)
	completion := meta.measure(t, func() error {
		_, _, e := origin.Outcome(callback)
		return e
	})
	redrive := meta.measure(t, func() error {
		_, e := origin.Redrive(&vmcommon.VMOutput{}, token, 1, "SETUP_SEALED", binding, 2, 1<<20)
		return e
	})

	for name, use := range map[string]sp238BudgetUse{"source": source, "destination": destination, "repeat": repeat, "completion": completion, "redrive": redrive} {
		t.Logf("SP238_SEAL_BUDGET_USE %s: %+v", name, use)
	}
	// MEASURED. The source consults the budget AND writes a new record: the
	// rate is consulted. The completion and the redrive consult the budget
	// and only rewrite an existing record. The shard's two operations do not
	// touch the chain-global budget (the destination's new records are the
	// shard's own).
	require.Equal(t, sp238BudgetUse{BudgetReads: 1, BudgetWrites: 1, NewRecords: 1, Rewrites: 0}, source, "source")
	// The destination wrote two new records until the setup half's seal
	// state item (a third key that held nothing before, the shard's own);
	// measured on the tree with that item: three. Still nothing of the
	// chain-global budget.
	require.Equal(t, sp238BudgetUse{BudgetReads: 0, BudgetWrites: 0, NewRecords: 3, Rewrites: 1}, destination, "destination")
	require.Equal(t, sp238BudgetUse{}, repeat, "repeat")
	require.Equal(t, sp238BudgetUse{BudgetReads: 1, BudgetWrites: 1, NewRecords: 0, Rewrites: 1}, completion, "completion")
	require.Equal(t, sp238BudgetUse{BudgetReads: 1, BudgetWrites: 1, NewRecords: 0, Rewrites: 1}, redrive, "redrive")
}

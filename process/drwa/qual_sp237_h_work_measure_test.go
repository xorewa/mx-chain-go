package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp237Meter counts the native store operations of the owners built over it:
// account loads and saves, data reads and writes, and the bytes read and
// written (key and value of a write, value of a read).
type sp237Meter struct {
	state.AccountsAdapter
	work sp237Work
}

type sp237Work struct {
	Loads, Saves, Reads, ReadBytes, Writes, WrittenBytes int
}

type sp237MeterAccount struct {
	sp232Account
	meter *sp237Meter
}

func (a *sp237MeterAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, depth, err := a.sp232Account.RetrieveValue(key)
	a.meter.work.Reads++
	a.meter.work.ReadBytes += len(value)
	return value, depth, err
}

func (a *sp237MeterAccount) SaveKeyValue(key, value []byte) error {
	a.meter.work.Writes++
	a.meter.work.WrittenBytes += len(key) + len(value)
	return a.sp232Account.SaveKeyValue(key, value)
}

func (m *sp237Meter) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	m.work.Loads++
	return &sp237MeterAccount{account.(sp232Account), m}, nil
}

func (m *sp237Meter) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.GetExistingAccount(address))
}

func (m *sp237Meter) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.LoadAccount(address))
}

func (m *sp237Meter) SaveAccount(account vmcommon.AccountHandler) error {
	m.work.Saves++
	if wrapped, ok := account.(*sp237MeterAccount); ok {
		account = wrapped.sp232Account
	}
	return m.AccountsAdapter.SaveAccount(account)
}

// measure runs one request and returns the work it did.
func (m *sp237Meter) measure(t *testing.T, run func() error) sp237Work {
	t.Helper()
	m.work = sp237Work{}
	require.NoError(t, run())
	return m.work
}

// The work of the LifecycleSeal carrier class, measured (owner decision entry
// 50, B1: provisional values for synthetic qualification come from the owning
// lane's own test runs, recorded with the measurement). Each of the five
// entries of the class is one step below. The numbers are the store
// operations and bytes of the product code on the test world of the seal row
// (three shards, a CEB with five dependencies); they are pinned here so that
// a change of the work shows.
func TestQualSP237LifecycleSealCarrierWorkMeasured(t *testing.T) {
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

	// The metachain owners over the meter.
	meta := &sp237Meter{AccountsAdapter: w.f.x.f.store}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: w.block, Prices: &sp237Prices{CarrierPrice{Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: 30}},
		Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	gate, _ := sp226Gate(t, meta)
	origin, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Funding: funding, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)

	// Source: admit the seal, reserve the funding, emit one call per shard.
	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		output := &vmcommon.VMOutput{}
		_, e := origin.Replicate(output, token, 1, "SETUP_SEALED", binding, 1<<20)
		legs = sp232Transfers(output)
		return e
	})
	require.Len(t, legs, 3)

	// Destination: one shard applies the seal, checks its local dependencies
	// and acknowledges, in one call.
	s := w.shards[1]
	shard := &sp237Meter{AccountsAdapter: s.store}
	shardGate, _ := sp226Gate(t, shard)
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: shard, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: s.f.reader.accounts.args.Hasher, Shard: 1, Shards: 3, RecordBytes: 4096, Dependencies: shardGate})
	require.NoError(t, err)
	// A shard applies the setup seal only with its setup owner (DRWA SP2-38,
	// the seal-time state item): the test source, as sp237Install gives it.
	require.NoError(t, seal.SetSetupReadiness(&sp237Readiness{}))
	var answer *vmcommon.VMOutput
	destination := shard.measure(t, func() error {
		var e error
		answer, e = seal.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(1), legs[1], "seal result hash"))
		return e
	})
	// The same call again: the repeat a redrive can cause.
	repeat := shard.measure(t, func() error {
		_, e := seal.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(1), legs[1], "seal result hash"))
		return e
	})

	// Success carrier: what the shard's answer carries back.
	callback := sp237Callback(1, answer)
	carried := 0
	for _, argument := range callback.Arguments {
		carried += len(argument)
	}

	// Completion: the metachain applies that shard's outcome.
	completion := meta.measure(t, func() error {
		_, _, e := origin.Outcome(callback)
		return e
	})

	// Redrive of one shard whose outcome has not arrived.
	redrive := meta.measure(t, func() error {
		_, e := origin.Redrive(&vmcommon.VMOutput{}, token, 1, "SETUP_SEALED", binding, 2, 1<<20)
		return e
	})

	// The measurement, pinned. A change of these numbers is a change of the
	// work and of the provisional values derived from it.
	// The source line with the second budget record (owner decision 114,
	// item 7; entry 117: written at genesis): the source retains one new
	// record, so its budget ask reads that 16-byte record once - one read
	// and 16 read bytes more than before (Reads 60, ReadBytes 2649).
	require.Equal(t, sp237Work{Loads: 56, Saves: 1, Reads: 61, ReadBytes: 2665, Writes: 2, WrittenBytes: 319}, source, "source")
	// The destination line with the seal's state item (owner decision 114,
	// item 5 A): this world's readiness source is a STUB that hands the seal
	// one short item, so the figure here - one write and 90 written bytes
	// more than before the item (Writes 3, WrittenBytes 263) - is a LOWER
	// BOUND of the destination's work. The figure with the product's setup
	// source is pinned in qual_sp238_s_seal_work_measure_test.go
	// (TestQualSP238SSealDestinationWorkWithTheRealSetupSource).
	require.Equal(t, sp237Work{Loads: 55, Saves: 2, Reads: 58, ReadBytes: 2529, Writes: 4, WrittenBytes: 353}, destination, "destination")
	require.Equal(t, sp237Work{Loads: 55, Saves: 0, Reads: 58, ReadBytes: 2612, Writes: 0, WrittenBytes: 0}, repeat, "a repeated call writes nothing")
	require.Equal(t, sp237Work{Loads: 1, Saves: 1, Reads: 3, ReadBytes: 424, Writes: 2, WrittenBytes: 319}, completion, "completion")
	require.Equal(t, sp237Work{Loads: 56, Saves: 1, Reads: 60, ReadBytes: 3041, Writes: 2, WrittenBytes: 319}, redrive, "redrive")
	// 50 bytes since the answer names its function first (17 bytes more than
	// the 33 of the first measurement).
	require.Equal(t, 50, carried, "success carrier")

	// Provisional values, for synthetic qualification only (owner decision
	// entry 50, B1). The rule is Lane H's and is recorded with the measurement:
	// each store operation at the entries upstream's schedule gasScheduleV9
	// already has for the same kind of work, as upstream's SaveKeyValue call
	// charges a write (BuiltInCost.SaveKeyValue per write, PersistPerByte and
	// StorePerByte per byte written) and one trie node and DataCopyPerByte per
	// byte for a read; a carrier at the economics' MinGasLimit and
	// GasPerDataByte per byte it carries.
	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
		minGasLimit, gasPerDataByte                = 50000, 1500
	)
	priced := func(w sp237Work) uint64 {
		return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
			uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
	}
	proposed := CarrierPrice{Source: priced(source), Destination: priced(destination),
		Success: minGasLimit + gasPerDataByte*uint64(carried), Completion: priced(completion)}
	// The refund carrier is not measured: no failure answer is produced in
	// these tests. It is computed for an answer of 66 bytes, the return code
	// and the longest refusal text of the seal call.
	proposed.Refund = minGasLimit + gasPerDataByte*66
	// Source: 9,942,250 is this test's rule applied to the moved source
	// figure above (entry 114 item 7: one read of the exempt record, entry
	// 117) - +1 read x 100,000 and +16 bytes x 50 over 9,841,450 - set by
	// owner decision 121. The formula above is unchanged; this price stays
	// provisional and synthetic, not a production price.
	// Destination: 10,209,450 is this test's rule applied to the stub-source
	// work above (9,119,450 before the seal's state item) - a lower bound,
	// as that line is; the start-up package's price takes the real-source
	// figure (owner decision 114, item 5 A).
	require.Equal(t, CarrierPrice{Source: 9942250, Destination: 10209450, Success: 125000, Refund: 149000, Completion: 4030200}, proposed)
	_, err = carrierLegGas(proposed)
	require.NoError(t, err, "the proposed entries give a leg its gas without overflow")

	t.Logf("SP2-37_PRICE provisional LifecycleSeal %+v", proposed)
	t.Logf("SP2-37_WORK source (3 legs)        %+v; call data %d bytes per leg", source, len(legs[1].Data))
	t.Logf("SP2-37_WORK destination (per leg)  %+v", destination)
	t.Logf("SP2-37_WORK destination repeat     %+v", repeat)
	t.Logf("SP2-37_WORK success carrier        %d bytes of arguments", carried)
	t.Logf("SP2-37_WORK completion (per leg)   %+v", completion)
	t.Logf("SP2-37_WORK redrive (one leg)      %+v", redrive)
}

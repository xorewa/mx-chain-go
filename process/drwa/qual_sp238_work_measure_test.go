package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// sp238Meter counts the native store operations of the owners built over it:
// account loads and saves, data reads and writes, and the bytes read and
// written (key and value of a write, value of a read). The same counting as
// the seal class's measurement (SP2-37), so that the two records compare.
type sp238Meter struct {
	state.AccountsAdapter
	work      sp238Work
	resources *s11Resources
}

type sp238Work struct {
	Loads, Saves, Reads, ReadBytes, Writes, WrittenBytes int
}

type sp238MeterAccount struct {
	sp232Account
	meter *sp238Meter
}

func (a *sp238MeterAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, depth, err := a.sp232Account.RetrieveValue(key)
	a.meter.work.Reads++
	a.meter.work.ReadBytes += len(value)
	if a.meter.resources != nil {
		a.meter.resources.depth(depth)
	}
	return value, depth, err
}

func (a *sp238MeterAccount) SaveKeyValue(key, value []byte) error {
	a.meter.work.Writes++
	a.meter.work.WrittenBytes += len(key) + len(value)
	return a.sp232Account.SaveKeyValue(key, value)
}

// AccountDataHandler gives the same counting to code that reads and writes
// through the account's data handler.
func (a *sp238MeterAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp238MeterData{a.sp232Account.AccountDataHandler(), a.meter}
}

type sp238MeterData struct {
	vmcommon.AccountDataHandler
	meter *sp238Meter
}

func (d *sp238MeterData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, depth, err := d.AccountDataHandler.RetrieveValue(key)
	d.meter.work.Reads++
	d.meter.work.ReadBytes += len(value)
	if d.meter.resources != nil {
		d.meter.resources.depth(depth)
	}
	return value, depth, err
}

func (d *sp238MeterData) SaveKeyValue(key, value []byte) error {
	d.meter.work.Writes++
	d.meter.work.WrittenBytes += len(key) + len(value)
	return d.AccountDataHandler.SaveKeyValue(key, value)
}

func (m *sp238Meter) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	m.work.Loads++
	return &sp238MeterAccount{account.(sp232Account), m}, nil
}

func (m *sp238Meter) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.GetExistingAccount(address))
}

func (m *sp238Meter) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return m.wrap(m.AccountsAdapter.LoadAccount(address))
}

func (m *sp238Meter) SaveAccount(account vmcommon.AccountHandler) error {
	m.work.Saves++
	if wrapped, ok := account.(*sp238MeterAccount); ok {
		account = wrapped.sp232Account
	}
	return m.AccountsAdapter.SaveAccount(account)
}

// SaveAccountWithJournalEffect counts the same native save operation and
// forwards the projection to the measured account's actual journal. The
// existing operation and byte-count model is unchanged.
func (m *sp238Meter) SaveAccountWithJournalEffect(account vmcommon.AccountHandler, effect state.AccountJournalEffect) error {
	m.work.Saves++
	if wrapped, ok := account.(*sp238MeterAccount); ok {
		account = wrapped.sp232Account
	}
	return m.AccountsAdapter.(state.AccountJournalEffectWriter).SaveAccountWithJournalEffect(account, effect)
}

func (m *sp238Meter) measure(t *testing.T, run func() error) sp238Work {
	t.Helper()
	m.work = sp238Work{}
	require.NoError(t, run())
	return m.work
}

// The work of the RegistryDelta carrier class, measured (owner decisions 50
// B1 and 59-A: provisional values for synthetic qualification only, by the
// one upstream-derived rule, from the owning lane's own test runs). Each of
// the class's entries is one step below. The numbers are the store operations
// and bytes of the product code in this world (three execution shards, one
// token whose creator returned three native results per shard, record bound
// 4,096 bytes); they are pinned so that a change of the work shows.
func TestQualSP238RegistryDeltaCarrierWorkMeasured(t *testing.T) {
	const shards = uint32(3)
	base := sp279NewRegistry(t, shards)
	meta := &sp238Meter{AccountsAdapter: base.store}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: base.hasher,
		Block: base.block, Prices: &sp238Prices{}, Limits: base.limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: base.hasher, Block: base.block, Funding: funding, Gas: func() uint64 { return 0 }, Shards: shards, Limits: base.limits,
		RecordBytes: 4096})
	require.NoError(t, err)
	registration, boundary, err := NewRegistryRegistration(meta,
		&testscommon.ShardsCoordinatorMock{NoShards: shards, CurrentShard: core.MetachainShardId}, 8)
	require.NoError(t, err)
	require.NoError(t, registration.SetCarrierFunding(funding))
	require.NoError(t, registration.SetRegistrationEffects(effects))

	// Source: the member step of a registration without the native creation —
	// the capacity read, the funding reservation, the member, its ordinal
	// entry and the count, the record of the nine withheld creator results,
	// and one delta per shard. The creator here writes nothing.
	creator := func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: sp279Total(sp279Delta, shards), OutputAccounts: map[string]*vmcommon.OutputAccount{}}
		index := uint32(0)
		for _, function := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, core.ESDTSetTokenType, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll} {
			for shard := uint32(0); shard < shards; shard++ {
				address := registryDeltaSystemAddress(shard)
				account := output.OutputAccounts[string(address)]
				if account == nil {
					account = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0)}
					output.OutputAccounts[string(address)] = account
				}
				index++
				account.OutputTransfers = append(account.OutputTransfers, vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0),
					Data: []byte(function + "@" + hexEncode([]byte(sp238Token))), SenderAddress: bytes.Clone(core.ESDTSCAddress)})
			}
		}
		return []byte(sp238Token), output, nil
	}
	source := meta.measure(t, func() error { return registration.RegisterToken(creator) })
	_, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	deltas := sp279Deltas(t, outputs[0])
	require.Len(t, deltas, int(shards))

	// Destination: one shard applies the member and holds the outcome.
	shardStore := &sp238Meter{AccountsAdapter: qualContainmentStore(t)}
	registry, err := NewShardRegistry(shardStore, 1)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	delta := sp222Delta(sp238Token, 0)
	delta.RecipientAddr, delta.GasProvided = registryDeltaSystemAddress(1), deltas[1].GasLimit
	var answer *vmcommon.VMOutput
	destination := shardStore.measure(t, func() error {
		var e error
		answer, e = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, delta)
		return e
	})
	require.Equal(t, vmcommon.Ok, answer.ReturnCode)
	repeat := shardStore.measure(t, func() error {
		_, e := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, delta)
		return e
	})

	// Success carrier: what the shard's answer carries back; and the data of
	// one delta.
	carried := 1 // the return code
	for _, argument := range answer.ReturnData {
		carried += len(argument)
	}
	deltaBytes := len(deltas[1].Data)

	// Completion: the metachain applies one shard's acknowledgement.
	returned := sp279Delta.Success + sp279Delta.Completion
	completion := meta.measure(t, func() error {
		_, _, e := effects.Acknowledge(sp279Callback(sp238Token, 0, 1, returned))
		return e
	})
	// Redrive of one shard that did not answer.
	redrive := meta.measure(t, func() error {
		_, e := effects.Redrive(&vmcommon.VMOutput{}, []byte(sp238Token), 2, 1<<20)
		return e
	})

	// The measured work, pinned.
	// The source retains new records: its read-only budget ask and its
	// write each read the withdrawals' count record (16 bytes) once (owner
	// decisions 114 item 7, 117). Before: Reads 10, ReadBytes 80.
	require.Equal(t, sp238Work{Loads: 4, Saves: 3, Reads: 12, ReadBytes: 112, Writes: 7, WrittenBytes: 1713}, source, "source")
	require.Equal(t, sp238Work{Loads: 1, Saves: 1, Reads: 2, ReadBytes: 0, Writes: 3, WrittenBytes: 128}, destination, "destination")
	require.Equal(t, sp238Work{Loads: 1, Saves: 0, Reads: 3, ReadBytes: 21, Writes: 0, WrittenBytes: 0}, repeat, "a repeated delta writes nothing")
	require.Equal(t, sp238Work{Loads: 2, Saves: 1, Reads: 4, ReadBytes: 1589, Writes: 2, WrittenBytes: 319}, completion, "completion")
	require.Equal(t, sp238Work{Loads: 2, Saves: 1, Reads: 4, ReadBytes: 1589, Writes: 2, WrittenBytes: 319}, redrive, "redrive")
	require.Equal(t, 21, carried, "return code, token identifier and ordinal")
	// 59 before DEFECTS 80; now with the delta's last argument, its retained
	// destination work ("@" and sixteen hexadecimal digits).
	require.Equal(t, 76, deltaBytes)

	// The one rule of owner decision 59-A (2a A), with the constants of the
	// repository's newest schedule and economics file, applied to the work.
	const (
		saveKeyValue    = 100000 // gasScheduleV9 BuiltInCost.SaveKeyValue
		persistPerByte  = 1000   // gasScheduleV9 PersistPerByte
		storePerByte    = 10000  // gasScheduleV9 StorePerByte
		trieLoadPerNode = 100000 // gasScheduleV9 TrieLoadPerNode
		dataCopyPerByte = 50     // gasScheduleV9 DataCopyPerByte
		minGasLimit     = 50000  // economics.toml MinGasLimit
		gasPerDataByte  = 1500   // economics.toml GasPerDataByte
	)
	gas := func(w sp238Work) int {
		return w.Writes*saveKeyValue + w.WrittenBytes*(persistPerByte+storePerByte) + w.Reads*trieLoadPerNode + w.ReadBytes*dataCopyPerByte
	}
	// The same rule on the moved source figure: +2 reads x 100,000 and +32
	// bytes x 50 over 20,547,000. Provisional (entry 59-A), installed in no
	// schedule file.
	require.Equal(t, 20748600, gas(source), "RegistryDeltaSource")
	require.Equal(t, 1908000, gas(destination), "RegistryDeltaDestination")
	require.Equal(t, 4188450, gas(completion), "RegistryDeltaCompletion")
	require.Equal(t, 81500, minGasLimit+carried*gasPerDataByte, "RegistryDeltaSuccess")
	// Refund: ZERO, PROVISIONAL (DEFECTS 72/73; Lane H's run refuse_m2, and
	// q2m-113517 for the admin class): a refused leg of every carrier class
	// consumes its whole gas at the shard, and its callback reaches the
	// metachain with no gas and no reader, so a non-zero Refund only
	// over-reserves. Before: 92,000, computed for the return code and
	// ErrInvalidRegistryDelta's text (28 bytes) - 10,500 per leg over Success.
	price := CarrierPrice{Source: uint64(gas(source)), Destination: uint64(gas(destination)), Success: uint64(minGasLimit + carried*gasPerDataByte),
		Refund: 0, Completion: uint64(gas(completion))}
	require.Equal(t, CarrierPrice{Source: 20748600, Destination: 1908000, Success: 81500, Refund: 0, Completion: 4188450}, price, "RegistryDelta")
	// The reservation under this price (DEFECTS 75: the entries above were
	// pinned, the reservation was not): each delta is given exactly its
	// destination work, its answer and its completion, and the funding takes
	// the source and three of them.
	legGas, err := carrierLegGas(price)
	require.NoError(t, err)
	require.Equal(t, uint64(1908000+81500+4188450), legGas, "a delta reserves destination, answer and completion; no refund")
	_, total, _, err := carrierReserve(^uint64(0), price.Source, shards, price)
	require.NoError(t, err)
	require.Equal(t, uint64(20748600)+uint64(shards)*legGas, total, "the source and one delta per shard")
}

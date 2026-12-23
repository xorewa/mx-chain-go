//go:build drwa_gas_measurement_qualification

package drwa

import (
	"fmt"
	"math/big"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Offline synthetic observations only. The configured maximum of 20 results
// is an input count for this probe, not a DRWA gas value or route admission.
const y07MeasuredResultsPerBlock = 20

type y07SourceWork struct {
	wallNS, cpuNS       int64
	mallocs, allocBytes uint64
	counts              s11ResourceCounts
}

func y07SourceMeasure(t *testing.T, r *s11Resources, step string, run func()) y07SourceWork {
	t.Helper()
	runtime.GC()
	start := r.begin(t)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	wall, cpu := time.Since(start.at).Nanoseconds(), s11CPU(t)-start.cpu
	r.stop()
	r.mu.Lock()
	counts := r.counts
	r.mu.Unlock()
	work := y07SourceWork{wallNS: wall, cpuNS: cpu, mallocs: after.Mallocs - before.Mallocs,
		allocBytes: after.TotalAlloc - before.TotalAlloc, counts: counts}
	t.Logf("Y07_SOURCE_MEASURE step=%s wall_ns=%d cpu_ns=%d mallocs=%d alloc_bytes=%d account_reads=%d account_writes=%d data_reads=%d data_writes=%d storage_reads=%d storage_writes=%d storage_read_bytes=%d storage_write_bytes=%d trie_reads=%d trie_writes=%d hashes=%d hash_input_bytes=%d marshals=%d marshal_bytes=%d unmarshals=%d unmarshal_bytes=%d", step,
		work.wallNS, work.cpuNS, work.mallocs, work.allocBytes, counts.accountReads, counts.accountWrites,
		counts.dataReads, counts.dataWrites, counts.storageReads, counts.storageWrites,
		counts.storageReadBytes, counts.storageWriteBytes, counts.trieGets, counts.trieUpdates,
		counts.hashes, counts.hashInput, counts.marshals, counts.marshalBytes, counts.unmarshals, counts.unmarshalBytes)
	return work
}

func y07AddWork(a, b y07SourceWork) y07SourceWork {
	a.wallNS += b.wallNS
	a.cpuNS += b.cpuNS
	a.mallocs += b.mallocs
	a.allocBytes += b.allocBytes
	a.counts.accountReads += b.counts.accountReads
	a.counts.accountWrites += b.counts.accountWrites
	a.counts.dataReads += b.counts.dataReads
	a.counts.dataWrites += b.counts.dataWrites
	a.counts.storageReads += b.counts.storageReads
	a.counts.storageWrites += b.counts.storageWrites
	a.counts.storageReadBytes += b.counts.storageReadBytes
	a.counts.storageWriteBytes += b.counts.storageWriteBytes
	a.counts.hashes += b.counts.hashes
	a.counts.hashInput += b.counts.hashInput
	a.counts.marshals += b.counts.marshals
	a.counts.marshalBytes += b.counts.marshalBytes
	a.counts.unmarshals += b.counts.unmarshals
	a.counts.unmarshalBytes += b.counts.unmarshalBytes
	return a
}

func y07MeasuredSource(t *testing.T) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *vmcommon.ContractCallInput) {
	t.Helper()
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200} // TEST ONLY
	quantity := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price, quantity: quantity,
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
	input := w.input()
	input.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.Len(t, w.quantity.Bytes(), 32)
	require.EqualValues(t, builtInCost+1590, input.GasProvided)
	return w, owner, input
}

func y07OrdinarySameInput(t *testing.T, w *claudeDirectFTSourceWorld, owner *NativeDirectHolderOwner, input *vmcommon.ContractCallInput, r *s11Resources) y07SourceWork {
	t.Helper()
	root, err := w.setup.args.Accounts.RootHash()
	require.NoError(t, err)
	args, _ := qualContainmentArgs(t, w.store.backing)
	ordinary, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	require.NoError(t, ordinary.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	builtins := routeBuiltinArgs(ordinary, w.source.Coordinator, w.sender)
	builtins.GasMap = owner.args.Builtins.GasMap
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	require.NoError(t, creator.SetPayableHandler(&routeOperationTestPayable{}))
	transfer, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	var output *vmcommon.VMOutput
	work := y07SourceMeasure(t, r, "ordinary-upstream-same-input", func() {
		sender, e := ordinary.GetExistingAccount(w.sender)
		require.NoError(t, e)
		output, e = transfer.ProcessBuiltinFunction(sender.(vmcommon.UserAccountHandler), nil, input)
		require.NoError(t, e)
		require.NoError(t, ordinary.SaveAccount(sender))
	})
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, f6MeasuredToken(t, ordinary, w.sender, w.token, builtins.Marshalizer).Sign())
	require.Equal(t, w.tx.Data, []byte(core.BuiltInFunctionESDTTransfer+"@"+fmt.Sprintf("%x@%x", w.token, w.quantity.Bytes())))
	t.Logf("Y07_SOURCE_BYTES step=ordinary-upstream-same-input input_data=%d output_accounts=%d", len(w.tx.Data), len(output.OutputAccounts))
	persistence := y07SourceMeasure(t, r, "ordinary-upstream-persist", func() {
		_, e := ordinary.Commit()
		require.NoError(t, e)
	})
	return y07AddWork(work, persistence)
}

func TestQualY07SourceGasMeasurement(t *testing.T) {
	config, err := os.ReadFile("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	require.Contains(t, string(config), "MaxResultsPerBlock = 20")
	economics, err := os.ReadFile("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	require.Contains(t, string(economics), `EnableEpoch = 2, MaxGasLimitPerBlock = "600000000"`)
	t.Log("Y07_SOURCE_LIMITS fixture_amount_bytes=32 configured_results_per_block=20 configured_epoch2_gas_per_block=600000000 block_gas_case=NOT_MEASURED")
	for _, count := range []int{1, y07MeasuredResultsPerBlock} {
		t.Run(fmt.Sprintf("max-amount-%d-independent-transfers", count), func(t *testing.T) {
			resources := &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}
			geom := &s11Geometry{resources: resources}
			s11Geometries.Store(t, geom)
			defer s11Geometries.Delete(t)
			var sourceTotal, ordinaryTotal y07SourceWork
			for i := 0; i < count; i++ {
				w, owner, input := y07MeasuredSource(t)
				if i == 0 {
					t.Logf("Y07_SOURCE_FIXTURE seed=%s schedule=synthetic-sp279-directft-1000-300-70-90-200 tx_gas_limit=%d input_gas_provided=%d", x40Q01R3PayerLabel, w.tx.GasLimit, input.GasProvided)
				}
				ordinary := y07OrdinarySameInput(t, w, owner, input, resources)
				ordinaryTotal = y07AddWork(ordinaryTotal, ordinary)
				var output *vmcommon.VMOutput
				debit := y07SourceMeasure(t, resources, "drwa-source-debit", func() {
					var e error
					output, e = owner.executeOriginalDirectFTSource(w.tx, input, w.selected(), w.auth)
					require.NoError(t, e)
				})
				require.EqualValues(t, 590, output.GasRemaining)
				require.Zero(t, x25SourceBalance(t, w).Sign())
				var envelope []byte
				frame := y07SourceMeasure(t, resources, "drwa-source-envelope", func() {
					var e error
					envelope, e = owner.NativeDirectFTSourceEnvelope(w.tx, w.auth)
					require.NoError(t, e)
				})
				fields, err := w.codec.unframeBatch(true, envelope, 5)
				require.NoError(t, err)
				require.Empty(t, fields[4])
				require.Equal(t, w.tx.Data, fields[2])
				require.NotEmpty(t, fields[3])
				t.Logf("Y07_SOURCE_BYTES transfer=%d input_data=%d amount=%d envelope=%d source_record=%d", i, len(w.tx.Data), len(w.quantity.Bytes()), len(envelope), len(w.systemValue(t, w.recordKey(t))))
				persistence := y07SourceMeasure(t, resources, "drwa-source-persist", func() {
					_, e := w.setup.args.Accounts.Commit()
					require.NoError(t, e)
				})
				receiptKey, err := sourceReceiptKey(w.codec, w.facts.OriginalHash)
				require.NoError(t, err)
				receipt, err := decodeSourceReceipt(w.codec, w.facts.OriginalHash, w.systemValue(t, receiptKey))
				require.NoError(t, err)
				require.Equal(t, SourceReceiptPending, receipt.Outcome)
				require.False(t, receipt.SourceFeeKnown, "the V2 fee handoff is outside this component probe")
				sourceTotal = y07AddWork(sourceTotal, y07AddWork(y07AddWork(debit, frame), persistence))
			}
			require.EqualValues(t, 238*count, sourceTotal.counts.accountReads)
			require.EqualValues(t, 270*count, sourceTotal.counts.dataReads)
			require.EqualValues(t, 230*count, sourceTotal.counts.storageReads)
			require.EqualValues(t, 26*count, sourceTotal.counts.storageWrites)
			require.EqualValues(t, 4*count, ordinaryTotal.counts.accountReads)
			require.EqualValues(t, 6*count, ordinaryTotal.counts.storageReads)
			require.EqualValues(t, 2*count, ordinaryTotal.counts.storageWrites)
			for _, row := range []struct {
				name string
				work y07SourceWork
			}{{"drwa-source", sourceTotal}, {"ordinary-upstream", ordinaryTotal}} {
				c := row.work.counts
				t.Logf("Y07_SOURCE_AGGREGATE method=%s independent_transfers=%d configured_result_cap=%d wall_ns=%d cpu_ns=%d mallocs=%d alloc_bytes=%d account_reads=%d account_writes=%d data_reads=%d data_writes=%d storage_reads=%d storage_writes=%d storage_read_bytes=%d storage_write_bytes=%d hashes=%d hash_input_bytes=%d marshals=%d marshal_bytes=%d unmarshals=%d unmarshal_bytes=%d",
					row.name, count, y07MeasuredResultsPerBlock, row.work.wallNS, row.work.cpuNS, row.work.mallocs,
					row.work.allocBytes, c.accountReads, c.accountWrites, c.dataReads, c.dataWrites,
					c.storageReads, c.storageWrites, c.storageReadBytes, c.storageWriteBytes,
					c.hashes, c.hashInput, c.marshals, c.marshalBytes, c.unmarshals, c.unmarshalBytes)
			}
		})
	}
}

//go:build drwa_y08_measurement_qualification

package drwa

import (
	"bytes"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

const y08Epoch2GasCap uint64 = 600_000_000 // read from economics.toml, NOT a DRWA tariff

// This uses Y07's native resource observers and timing method. Counts are
// physical fixture operations, not gas units; a price is never selected here.
func y08CapMeasure(t *testing.T, r *s11Resources, step string, count int, gasSum uint64, run func()) {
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
	c := r.counts
	r.mu.Unlock()
	t.Logf("Y08_CAP_MEASURE step=%s results=%d scr_gas_limit_sum=%d wall_ns=%d cpu_ns=%d mallocs=%d alloc_bytes=%d account_reads=%d account_writes=%d data_reads=%d data_writes=%d storage_reads=%d storage_writes=%d storage_read_bytes=%d storage_write_bytes=%d hashes=%d hash_input_bytes=%d marshals=%d marshal_bytes=%d unmarshals=%d unmarshal_bytes=%d",
		step, count, gasSum, wall, cpu, after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc,
		c.accountReads, c.accountWrites, c.dataReads, c.dataWrites, c.storageReads, c.storageWrites,
		c.storageReadBytes, c.storageWriteBytes, c.hashes, c.hashInput, c.marshals, c.marshalBytes,
		c.unmarshals, c.unmarshalBytes)
}

func y08CapResources(t *testing.T) *s11Resources {
	t.Helper()
	r := &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}
	s11Geometries.Store(t, &s11Geometry{resources: r})
	t.Cleanup(func() { s11Geometries.Delete(t) })
	return r
}

// Y07's exact-provision source cannot admit a max-gas original. This test
// signs a real synthetic 600m-gas original and proves rejection before debit.
func TestQualY08ConfiguredPerTransactionGasCapSourceRefusal(t *testing.T) {
	y08CheckConfiguredCaps(t)
	r := y08CapResources(t)
	base, _, baseInput := y08MeasuredSourceWorld(t)
	baseUnits := base.tx.GasLimit - baseInput.GasProvided
	require.Less(t, baseUnits, y08Epoch2GasCap)
	w, owner, input := y08MeasuredSourceWorldWithExtra(t, y08Epoch2GasCap-baseUnits)
	require.Equal(t, y08Epoch2GasCap, w.tx.GasLimit)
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
	var ordinaryOutput *vmcommon.VMOutput
	y08CapMeasure(t, r, "same-input-ordinary-builtin-and-commit", 1, w.tx.GasLimit, func() {
		sender, e := ordinary.GetExistingAccount(w.sender)
		require.NoError(t, e)
		ordinaryOutput, e = transfer.ProcessBuiltinFunction(sender.(vmcommon.UserAccountHandler), nil, input)
		require.NoError(t, e)
		require.NoError(t, ordinary.SaveAccount(sender))
		_, e = ordinary.Commit()
		require.NoError(t, e)
	})
	require.Equal(t, vmcommon.Ok, ordinaryOutput.ReturnCode)
	require.Zero(t, f6MeasuredToken(t, ordinary, w.sender, w.token, builtins.Marshalizer).Sign())
	before := x25SourceBalance(t, w)
	var observed error
	y08CapMeasure(t, r, "signed-source-admission-refusal", 1, w.tx.GasLimit, func() {
		_, observed = owner.executeOriginalDirectFTSource(w.tx, input, w.selected(), w.auth)
	})
	require.ErrorIs(t, observed, ErrCarrierUnderfunded)
	after, err := w.setup.args.Accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, before, x25SourceBalance(t, w))
	t.Logf("Y08_CAP_RESULT case=per-transaction configured_gas=%d signed_original=true admitted=false debited=false return_carrier=false", w.tx.GasLimit)
}

// The only authorized destination observation at the configured ceiling is a
// detached, test-wired component fixture. One SCR occupies the whole cap; 20
// SCRs share one state and sum exactly to the block cap. This does not claim
// source admission, native block execution, credit, fee or return emission.
func TestQualY08DetachedDestinationAtConfiguredGasCaps(t *testing.T) {
	y08CheckConfiguredCaps(t)
	for _, shape := range []struct {
		name   string
		count  int
		perSCR uint64
	}{
		{name: "one-max-gas-transaction", count: 1, perSCR: y08Epoch2GasCap},
		{name: "twenty-result-max-gas-block-shape", count: y08MeasuredResultCount, perSCR: y08Epoch2GasCap / y08MeasuredResultCount},
	} {
		t.Run(shape.name, func(t *testing.T) {
			require.Equal(t, y08Epoch2GasCap, uint64(shape.count)*shape.perSCR)
			r := y08CapResources(t)
			w, _, _ := y08MeasuredSourceWorld(t)
			f, pending, boundary := y08PendingMeasureOwner(t)
			coord, err := sharding.NewMultiShardCoordinator(3, w.source.Coordinator.ComputeId(w.destination))
			require.NoError(t, err)
			parser := smartContract.NewArgumentParser()
			results := make([]*smartContractResult.SmartContractResult, shape.count)
			minis := make([][]byte, shape.count)
			projections := make([]map[string]recipientEnvelopeOrigin, shape.count)
			for i := range results {
				results[i], minis[i], projections[i] = y08SelectedEnvelope(t, w, coord, i)
				results[i].GasLimit = shape.perSCR
				results[i].GasPrice = w.tx.GasPrice
				require.Positive(t, results[i].GasPrice)
			}
			selected := make([]*recipientEnvelopeSelection, shape.count)
			y08CapMeasure(t, r, "detached-destination-six-checks", shape.count, y08Epoch2GasCap, func() {
				for i, scr := range results {
					ok, item, e := selectRecipientEnvelope(scr, minis[i], projections[i], w.codec, parser, coord,
						func([]byte) (bool, error) { return true, nil })
					require.NoError(t, e)
					require.True(t, ok)
					require.Empty(t, item.pendingReason)
					selected[i] = item
				}
			})
			heads := [][]byte{f.records.codec.hasher.Compute("CEB-head"), f.records.codec.hasher.Compute("classification-head"), f.records.codec.hasher.Compute("price-head")}
			sort.Slice(heads, func(i, j int) bool { return bytes.Compare(heads[i], heads[j]) < 0 })
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				y08CapMeasure(t, r, "detached-pending-and-all-appends", shape.count, y08Epoch2GasCap, func() {
					for i, item := range selected {
						deps := make([]recipientDependency, len(heads))
						for j, head := range heads {
							deps[j] = recipientDependency{head: head, version: uint64(7 + j)}
						}
						record := recipientPendingRecord{effect: item.effect, envelopeHash: f.records.codec.hasher.Compute(string(results[i].Data)),
							originalHash: item.originalHash, source: item.source, destination: item.destination,
							origin:   SourceReceiptCoordinates{Shard: item.sourceShard, Epoch: item.sourceEpoch, Nonce: item.sourceNonce, Round: item.sourceRound},
							gasPrice: results[i].GasPrice, retainedUnits: results[i].GasLimit, dependencies: deps,
							reason: "SYNTHETIC-CAP-WAIT", phase: recipientEffectPending}
						require.NoError(t, pending.write(op, 10, record))
						for j, head := range heads {
							require.NoError(t, pending.appendWait(op, 10, item.effect, head, uint64(7+j)))
						}
					}
				})
				return nil, nil
			})
			require.NoError(t, err)
			y08CapMeasure(t, r, "detached-shared-state-commit", shape.count, y08Epoch2GasCap, func() {
				_, e := f.store.Commit()
				require.NoError(t, e)
			})
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			for _, item := range selected {
				record, e := pending.readEffect(account, item.effect)
				require.NoError(t, e)
				require.Equal(t, shape.perSCR, record.retainedUnits)
				require.Len(t, record.dependencies, len(heads))
				for _, dep := range record.dependencies {
					require.True(t, dep.queued)
				}
			}
			t.Logf("Y08_CAP_RESULT case=%s results=%d per_scr_gas_limit=%d gas_limit_sum=%d queue_appends=%d shared_state=true source_admission=REFUSED_BY_CURRENT_EXACT_PROVISION native_block_processor=NOT_RUN", shape.name, shape.count, shape.perSCR, y08Epoch2GasCap, shape.count*len(heads))
		})
	}
}

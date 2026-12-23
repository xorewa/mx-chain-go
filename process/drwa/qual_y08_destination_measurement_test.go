//go:build drwa_y08_measurement_qualification

package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// All amounts, prices, timings and counts below are synthetic qualification
// observations. They select no production gas, W, route or return carrier.
const y08MeasuredResultCount = 20

func y08MeasureStep(t *testing.T, name string, effects, appends, payloadBytes int, run func()) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpu, started := s11CPU(t), time.Now()
	run()
	wall, usedCPU := time.Since(started).Nanoseconds(), s11CPU(t)-cpu
	runtime.ReadMemStats(&after)
	t.Logf("Y08_MEASURE step=%s effects=%d appends=%d payload_bytes=%d wall_ns=%d cpu_ns=%d mallocs=%d alloc_bytes=%d", name, effects, appends, payloadBytes,
		wall, usedCPU, after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc)
}

func y08CheckConfiguredCaps(t *testing.T) {
	t.Helper()
	config, err := os.ReadFile("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	require.Contains(t, string(config), "MaxResultsPerBlock = 20")
	economics, err := os.ReadFile("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	require.Contains(t, string(economics), `EnableEpoch = 2, MaxGasLimitPerBlock = "600000000"`)
	require.Contains(t, string(economics), `MaxGasLimitPerTx = "600000000"`)
	t.Log("Y08_LIMITS fixture_amount_bytes=32 configured_result_cap=20 configured_epoch2_gas_per_tx=600000000 configured_epoch2_gas_per_block=600000000 tx_gas_cap=NOT_MEASURED shared_block_gas_cap=NOT_MEASURED")
}

// Same signed original and exact pre-debit AccountsDB root as Y07's source
// probe. The ordinary branch is a builtin-plus-commit control, not full V2.
func y08MeasuredSourceWorld(t *testing.T) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *vmcommon.ContractCallInput) {
	return y08MeasuredSourceWorldWithExtra(t, 0)
}

func y08MeasuredSourceWorldWithExtra(t *testing.T, gasExtra uint64) (*claudeDirectFTSourceWorld, *NativeDirectHolderOwner, *vmcommon.ContractCallInput) {
	t.Helper()
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	if gasExtra == 0 {
		gasExtra = builtInCost + 1590 // existing exact-provision synthetic fixture
	}
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200} // SYNTHETIC only
	quantity := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: gasExtra, price: &price, quantity: quantity,
	})
	w, owner, _ := x25DirectFTSourceFromWorld(t, w)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: &x40SourceReadinessSpecimen{}, RecordBytes: claudeDirectFTLimits.recordBytes,
		AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier // test-only explicit source wiring
	input := w.input()
	input.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.Len(t, w.quantity.Bytes(), claudeDirectFTLimits.amountBytes)
	return w, owner, input
}

func TestQualY08SameInputOrdinaryPerTransferMeasurement(t *testing.T) {
	y08CheckConfiguredCaps(t)
	for _, count := range []int{1, y08MeasuredResultCount} {
		t.Run(fmt.Sprintf("independent-%d", count), func(t *testing.T) {
			for index := 0; index < count; index++ {
				w, owner, input := y08MeasuredSourceWorld(t)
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
				y08MeasureStep(t, "ordinary-builtin-and-commit", 1, 0, len(w.tx.Data), func() {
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
				y08MeasureStep(t, "drwa-debit-and-commit", 1, 0, len(w.tx.Data), func() {
					output, e := owner.executeOriginalDirectFTSource(w.tx, input, w.selected(), w.auth)
					require.NoError(t, e)
					require.Equal(t, vmcommon.Ok, output.ReturnCode)
					_, e = w.setup.args.Accounts.Commit()
					require.NoError(t, e)
				})
				require.Zero(t, x25SourceBalance(t, w).Sign())
				if index == 0 {
					t.Logf("Y08_FIXTURE seed=%s token_bytes=%d amount_bytes=%d input_data=%d same_pre_debit_root=true ordinary_scope=builtin_plus_commit drwa_scope=debit_plus_commit", x40Q01R3PayerLabel, len(w.token), len(w.quantity.Bytes()), len(w.tx.Data))
				}
			}
			t.Logf("Y08_COUNT independent_transfers=%d shared_block=false block_gas_cap=NOT_MEASURED", count)
		})
	}
}

func y08SelectedEnvelope(t *testing.T, w *claudeDirectFTSourceWorld, coord sharding.Coordinator, index int) (*smartContractResult.SmartContractResult, []byte, map[string]recipientEnvelopeOrigin) {
	t.Helper()
	frame := func(fields ...[]byte) []byte {
		value, err := w.codec.frameBatch(true, fields...)
		require.NoError(t, err)
		return value
	}
	hasher := w.codec.hasher
	original := hasher.Compute(fmt.Sprintf("original-%d", index))
	mini := hasher.Compute(fmt.Sprintf("mini-%d", index))
	sourceShard := w.source.Coordinator.ComputeId(w.sender)
	origin := frame(directFTU32(sourceShard), directFTU32(9), certificateNumber(17), certificateNumber(21), original, certificateNumber(0))
	context := frame([]byte(directFTContextTag), directFTU32(1), hasher.Compute(fmt.Sprintf("effect-%d", index)), []byte(directFTKind), origin,
		w.token, directFTU32(uint32(core.Fungible)), certificateNumber(0), w.quantity.Bytes(), nil, w.sender, w.destination,
		certificateNumber(4), []byte("gated-direct"), nil, hasher.Compute("synthetic-price-identity"),
		certificateNumber(100), certificateNumber(10), certificateNumber(10), certificateNumber(10), nil)
	envelope := frame([]byte(recipientEnvelopeTag), directFTU32(1), w.tx.Data, context, nil)
	result := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(w.sender), RcvAddr: bytes.Clone(w.destination),
		Value: big.NewInt(0), Data: []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind, envelope)),
		PrevTxHash: original, OriginalTxHash: original, CallType: vmdata.DirectCall}
	projection := map[string]recipientEnvelopeOrigin{string(mini): {producer: sourceShard, epoch: 9, nonce: 17, round: 21}}
	require.Equal(t, coord.SelfId(), coord.ComputeId(w.destination))
	return result, mini, projection
}

func TestQualY08DestinationChecksAtSyntheticTransferAndResultCaps(t *testing.T) {
	y08CheckConfiguredCaps(t)
	w, _, _ := y08MeasuredSourceWorld(t)
	destinationShard := w.source.Coordinator.ComputeId(w.destination)
	coord, err := sharding.NewMultiShardCoordinator(3, destinationShard)
	require.NoError(t, err)
	require.NotEqual(t, coord.SelfId(), coord.ComputeId(w.sender))
	parser := smartContract.NewArgumentParser()
	for _, count := range []int{1, y08MeasuredResultCount} {
		t.Run(fmt.Sprintf("results-%d", count), func(t *testing.T) {
			results := make([]*smartContractResult.SmartContractResult, count)
			minis := make([][]byte, count)
			projections := make([]map[string]recipientEnvelopeOrigin, count)
			for i := range results {
				results[i], minis[i], projections[i] = y08SelectedEnvelope(t, w, coord, i)
			}
			y08MeasureStep(t, "destination-six-checks", count, 0, len(results[0].Data), func() {
				for i, result := range results {
					selected, context, e := selectRecipientEnvelope(result, minis[i], projections[i], w.codec, parser, coord,
						func([]byte) (bool, error) { return true, nil })
					require.NoError(t, e)
					require.True(t, selected)
					require.Empty(t, context.pendingReason)
					require.Equal(t, w.quantity, context.quantity)
				}
			})
			t.Logf("Y08_COUNT result_count=%d shared_state=false configured_result_cap=%d block_gas_cap=NOT_MEASURED", count, y08MeasuredResultCount)
		})
	}
}

func y08PendingMeasureOwner(t *testing.T) (*qualScopedFixture, *recipientPendingRecords, *RollbackContainment) {
	t.Helper()
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // TEST ONLY; production remains OFF
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err = f.store.Commit()
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	return f, &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
		EnableOQ4DestinationExemptBudget: true}, boundary
}

func TestQualY08PendingAndEveryDeclaredQueueAppendAtResultCap(t *testing.T) {
	y08CheckConfiguredCaps(t)
	w, _, _ := y08MeasuredSourceWorld(t)
	for _, count := range []int{1, y08MeasuredResultCount} {
		for _, dependencyCount := range []int{1, 3} { // CEB, classification and pinned price: first-FT declared classes
			t.Run(fmt.Sprintf("effects-%d-dependencies-%d", count, dependencyCount), func(t *testing.T) {
				f, owner, boundary := y08PendingMeasureOwner(t)
				heads := [][]byte{f.records.codec.hasher.Compute("CEB-head"), f.records.codec.hasher.Compute("classification-head"), f.records.codec.hasher.Compute("price-head")}
				sort.Slice(heads, func(i, j int) bool { return bytes.Compare(heads[i], heads[j]) < 0 })
				var effects [][]byte
				err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					y08MeasureStep(t, "pending-record-write", count, 0, len(w.tx.Data), func() {
						for i := 0; i < count; i++ {
							effect := f.records.codec.hasher.Compute(fmt.Sprintf("pending-%d", i))
							effects = append(effects, effect)
							deps := make([]recipientDependency, dependencyCount)
							for j := range deps {
								deps[j] = recipientDependency{head: heads[j], version: uint64(7 + j)}
							}
							record := recipientPendingRecord{effect: effect, envelopeHash: f.records.codec.hasher.Compute("envelope"),
								originalHash: bytes.Clone(w.facts.OriginalHash), source: bytes.Clone(w.sender), destination: bytes.Clone(w.destination),
								origin:   SourceReceiptCoordinates{Shard: w.source.Coordinator.ComputeId(w.sender), Epoch: 9, Nonce: 17, Round: 21},
								gasPrice: 1, retainedUnits: 100, dependencies: deps, reason: "SYNTHETIC-WAIT", phase: recipientEffectPending}
							require.NoError(t, owner.write(op, 10, record))
						}
					})
					y08MeasureStep(t, "all-exact-queue-appends", count, count*dependencyCount, len(w.tx.Data), func() {
						for _, effect := range effects {
							for j := 0; j < dependencyCount; j++ {
								require.NoError(t, owner.appendWait(op, 10, effect, heads[j], uint64(7+j)))
							}
						}
					})
					return nil, nil
				})
				require.NoError(t, err)
				y08MeasureStep(t, "pending-and-queue-commit", count, count*dependencyCount, len(w.tx.Data), func() {
					_, err = f.store.Commit()
					require.NoError(t, err)
				})
				account, err := f.records.codec.state.systemAccount()
				require.NoError(t, err)
				for _, effect := range effects {
					record, e := owner.readEffect(account, effect)
					require.NoError(t, e)
					require.Equal(t, recipientEffectPending, record.phase)
					require.Len(t, record.dependencies, dependencyCount)
					for _, dep := range record.dependencies {
						require.True(t, dep.queued)
						require.False(t, dep.resolved)
					}
				}
				t.Logf("Y08_COUNT effects=%d exact_queue_appends=%d shared_state=true configured_result_cap=%d block_gas_cap=NOT_MEASURED", count, count*dependencyCount, y08MeasuredResultCount)
			})
		}
	}
}

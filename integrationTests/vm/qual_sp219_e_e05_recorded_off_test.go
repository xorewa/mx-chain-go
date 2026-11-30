package vm

import (
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
)

// SP2-19 E05 (Lane E; Lane S's map CONSUMER_MAP.md L121: "None is measured on
// a DRWA enforced-block world with the flag off"). Rows 18, 19 and 21 are no
// DRWA prerequisite: a configuration activating one of them after
// DRWAEnforcementEnableEpoch is admitted, and its enforced blocks run with
// the flag OFF (factory/core TestQualSP219SE05RecordedRowsCarryTheirLoaded
// Values: moved to 7, CheckEnforcedBlock(3, 440) admitted). Here every route
// of a regulated token through an execution shard (Lane S's SP2-18 world:
// the shard's real transaction, smart-contract and built-in processing with
// the production built-in admission) runs with the row's flag OFF and ON,
// with the node's flag handler counting the reads of that flag; and the
// ordinary token's applied and failed transfers run on the DRWA node and on
// the native node in both states. Row 20 is Lane S's TestQualSP219S
// RegulatedContractRoutesWithTheDestinationRollbackOff. Row 09 OFF at an
// enforced block turned every failed transaction into a DRWA execution error
// (DEFECTS 84); admission now refuses that configuration (factory/core
// TestQualSP219ED84SendAlwaysAtEveryEnforcedEpoch), and the shipped values
// are TestQualSP219ED84ShippedValuesKeepTheFailedTransaction.
var qualSP219ERecordedRows = []struct {
	row  string
	flag core.EnableEpochFlag
	off  config.EnableEpochs
	// the routes on which the regulated run reads the flag (measured)
	reads []string
}{
	{"18", common.FixDataTrieLeafValidationFlag, config.EnableEpochs{FixDataTrieLeafValidationEnableEpoch: 10},
		[]string{"(c) the forwarder's async call to the vault"}},
	{"19", common.FixCorrectSmallIntAndGasLimitsFlag, config.EnableEpochs{FixCorrectSmallIntAndGasLimitsEnableEpoch: 10},
		[]string{"(b) the vault sends it back", "(c) the forwarder's async call to the vault"}},
	{"21", common.KeepReturnDataOnAsyncTransferCallbackFlag, config.EnableEpochs{KeepReturnDataOnAsyncTransferCallbackEnableEpoch: 10},
		nil},
}

// qualSP219ERoutes is every route of a token through an execution shard's
// transaction processor: the direct and relayed v3 transfers and Lane S's
// three contract routes.
func qualSP219ERoutes() map[string]func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
	routes := map[string]func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction{
		"direct transfer": func(_, _ []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218STransfer(token, amount, 500_000)
		},
		"relayed v3 transfer": func(_, _ []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SRelayed(qualSP218STransfer(token, amount, 500_000))
		},
	}
	for name, route := range qualSP219SRoutes() {
		routes[name] = route
	}
	return routes
}

// qualSP219ERunRoute runs one route on a fresh world over epochs: the DRWA
// node (drwa) or the native one, the vault holding 50 of the token.
func qualSP219ERunRoute(t *testing.T, drwa bool, epochs config.EnableEpochs, flag core.EnableEpochFlag,
	route func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction,
	token string, amount int64) qualSP219SRun {
	t.Helper()
	counting := &qualSP219SCounting{flag: flag}
	ctx := qualSP218STxEpochs(t, drwa, nil, epochs, func(h common.EnableEpochsHandler) common.EnableEpochsHandler {
		counting.EnableEpochsHandler = h
		return counting
	})
	w := &qualSP218SWorld{drwa: ctx, native: qualSP218STxEpochs(t, false, nil, epochs, nil)}
	qualSP218SWorldSeed(t, w)
	vault := qualSP218SDeploy(t, ctx, "esdt/testdata/vault-0.41.2.wasm")
	forwarder := qualSP218SDeploy(t, ctx, "esdt/testdata/forwarder-raw.wasm")
	qualSP218SGive(t, ctx, vault, token, 50)
	addresses := [][]byte{qualSP218SSender, qualSP218SReceiver, qualSP218SRelayer, qualSP218SGuardian, qualSP218SOther, vault, forwarder}
	holders := func() [4]int64 {
		return [4]int64{qualSP218SToken(t, ctx, qualSP218SSender, token), qualSP218SToken(t, ctx, vault, token),
			qualSP218SToken(t, ctx, forwarder, token), qualSP218SToken(t, ctx, qualSP218SReceiver, token)}
	}
	egld := func() *big.Int {
		total := big.NewInt(0)
		for _, address := range addresses {
			total.Add(total, qualSP218SEGLD(t, ctx, address))
		}
		return total
	}
	before, egldBefore := holders(), egld()
	ctx.TxsLogsProcessor.Clean()
	readsBefore := counting.reads.Load()
	run := qualSP219SRun{out: qualSP218SRun(t, ctx, route(vault, forwarder, token, amount))}
	run.reads = counting.reads.Load() - readsBefore
	run.logs, run.holders, run.egld = qualSP219SLogs(ctx), holders(), egld()
	fees, ok := new(big.Int).SetString(run.out.fees, 10)
	require.True(t, ok)
	require.Zero(t, new(big.Int).Sub(egldBefore, run.egld).Cmp(fees), "EGLD conserved: what left the accounts is the fee")
	if drwa && token == qualSP218SRegulated {
		require.Equal(t, before, run.holders, "the regulated token moves nowhere")
	}
	return run
}

func TestQualSP219ERecordedRowsOffAtAnEnforcedBlock(t *testing.T) {
	routes := qualSP219ERoutes()
	for _, row := range qualSP219ERecordedRows {
		t.Run("row "+row.row, func(t *testing.T) {
			var reached []string
			for name, route := range routes {
				t.Run(name, func(t *testing.T) {
					on := qualSP219ERunRoute(t, true, config.EnableEpochs{}, row.flag, route, qualSP218SRegulated, 10)
					off := qualSP219ERunRoute(t, true, row.off, row.flag, route, qualSP218SRegulated, 10)
					t.Logf("SP2-19_E05_OFF row %s | %s | reads=%d/%d code=%v/%v err=%q/%q fees=%s/%s", row.row, name, on.reads, off.reads,
						on.out.code, off.out.code, on.out.err, off.out.err, on.out.fees, off.out.fees)
					// The DRWA decision with the flag off is the decision with it on.
					require.Equal(t, on.out.code, off.out.code, "code")
					require.Equal(t, on.out.err, off.out.err, "error")
					require.Equal(t, on.holders, off.holders, "the regulated holdings")
					require.Equal(t, on.reads, off.reads, "the same reads of the flag in both states")
					if on.reads > 0 {
						reached = append(reached, name)
					}
					if row.row == "19" && name == "(c) the forwarder's async call to the vault" {
						// MEASURED (run e05r19-172842): the flag changes the fee
						// of this route's failure natively too - the native
						// node's failure of the same route (more than the vault
						// holds) pays a different fee in the two states - so the
						// difference is the native gas rule, not a DRWA one.
						require.NotEqual(t, on.out.fees, off.out.fees, "the native gas rule applies to the denial")
						nativeOn := qualSP219ERunRoute(t, false, config.EnableEpochs{}, row.flag, route, qualSP218SRegulated, 1000)
						nativeOff := qualSP219ERunRoute(t, false, row.off, row.flag, route, qualSP218SRegulated, 1000)
						require.NotEqual(t, nativeOn.out.fees, nativeOff.out.fees, "and to the native failure of the same route")
						return
					}
					require.Equal(t, on.out.fees, off.out.fees, "fee")
					require.Equal(t, on.logs, off.logs, "logs")
					require.Equal(t, on.out.root, off.out.root, "the whole state")
				})
			}
			sort.Strings(reached)
			expected := append([]string(nil), row.reads...)
			sort.Strings(expected)
			require.Equal(t, len(expected), len(reached), "the routes that read the flag: %v", reached)
			if len(expected) > 0 {
				require.Equal(t, expected, reached, "the routes that read the flag")
			}
		})
	}
}

// The ordinary token on the DRWA node at an enforced block with each of the
// three rows off and on: its applied and failed transfers on every route are
// exactly the native node's (contract §2: ordinary flows keep upstream
// behaviour).
func TestQualSP219ERecordedRowsOrdinaryIsNativeInBothStates(t *testing.T) {
	routes := qualSP219ERoutes()
	for _, row := range qualSP219ERecordedRows {
		for state, epochs := range map[string]config.EnableEpochs{"on": {}, "off": row.off} {
			for name, route := range routes {
				for _, amount := range []int64{10, 1000} {
					drwa := qualSP219ERunRoute(t, true, epochs, row.flag, route, qualSP218SOrdinary, amount)
					native := qualSP219ERunRoute(t, false, epochs, row.flag, route, qualSP218SOrdinary, amount)
					label := []any{"row %s %s amount %d flag %s", row.row, name, amount, state}
					require.Equal(t, native.out.code, drwa.out.code, label...)
					require.Equal(t, native.out.err, drwa.out.err, label...)
					require.Equal(t, native.out.fees, drwa.out.fees, label...)
					require.Equal(t, native.holders, drwa.holders, label...)
					require.Equal(t, native.logs, drwa.logs, label...)
					require.Equal(t, native.out.root, drwa.out.root, label...)
				}
			}
		}
	}
}

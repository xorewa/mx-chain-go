package vm

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
)

// E05 row 20 (SP2-19, Lane S, at Claude A's direction): the VM's output
// rollback on a failed destination context (mx-chain-vm-go v1.5.52
// vmhost/hostCore/execution.go L304-318) is gated by OutputRollbackOnDest
// ContextFlag, which DRWA admission does not require. Part A L7328 names that
// code ("qualify denial, transfer-and-execute, nested errors, ordinary-token
// behavior, output/log removal"); A L11672 asks for "denied contract-origin/
// transfer-and-execute cases with value conservation". MEASURED here: SP2-18
// R4's three contract routes (TestQualSP218SAsyncAndContractRoutesDoNotMove
// TheRegulatedToken) on worlds whose OutputRollbackOnDestContextEnableEpoch is
// 10, so every block runs at epoch 0 with the rollback OFF, against the same
// worlds with every flag at 0 (rollback ON, R4's own world).

type qualSP219SRun struct {
	out     qualSP218SOutcome
	logs    []string
	holders [4]int64
	egld    *big.Int
	reads   int64 // the VM's reads of OutputRollbackOnDestContextFlag during the run
}

// qualSP219SCounting counts the reads of one flag on the node's handler (the
// one the VM's host is given), so the measurement shows the gated code ran.
type qualSP219SCounting struct {
	common.EnableEpochsHandler
	flag  core.EnableEpochFlag
	reads atomic.Int64
}

func (c *qualSP219SCounting) IsFlagEnabled(flag core.EnableEpochFlag) bool {
	if flag == c.flag {
		c.reads.Add(1)
	}
	return c.EnableEpochsHandler.IsFlagEnabled(flag)
}

func (c *qualSP219SCounting) IsFlagEnabledInEpoch(flag core.EnableEpochFlag, epoch uint32) bool {
	if flag == c.flag {
		c.reads.Add(1)
	}
	return c.EnableEpochsHandler.IsFlagEnabledInEpoch(flag, epoch)
}

func qualSP219SRoutes() map[string]func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
	h := func(s string) string { return hex.EncodeToString([]byte(s)) }
	n := func(v int64) string { return hex.EncodeToString(big.NewInt(v).Bytes()) }
	return map[string]func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction{
		"(a) transfer-and-execute into the vault": func(vault, _ []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(vault, "ESDTTransfer@"+h(token)+"@"+n(amount)+"@"+h("accept_funds"))
		},
		"(b) the vault sends it back": func(vault, _ []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(vault, "retrieve_funds@"+h(token)+"@@"+n(amount))
		},
		"(c) the forwarder's async call to the vault": func(vault, forwarder []byte, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(forwarder, "forward_async_call@"+hex.EncodeToString(vault)+"@"+h("retrieve_funds")+"@"+h(token)+"@@"+n(amount))
		},
	}
}

// qualSP219SLogs is every log event of the block so far, as text.
func qualSP219SLogs(ctx *VMTestContext) []string {
	var lines []string
	for _, entry := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
		for _, event := range entry.GetLogHandler().GetLogEvents() {
			topics := make([]string, 0, len(event.GetTopics()))
			for _, topic := range event.GetTopics() {
				topics = append(topics, hex.EncodeToString(topic))
			}
			lines = append(lines, fmt.Sprintf("%s|%s|%s|%s", event.GetIdentifier(), hex.EncodeToString(event.GetAddress()),
				strings.Join(topics, ","), hex.EncodeToString(event.GetData())))
		}
	}
	sort.Strings(lines)
	return lines
}

func TestQualSP219SRegulatedContractRoutesWithTheDestinationRollbackOff(t *testing.T) {
	states := map[string]config.EnableEpochs{
		"rollback on":  {},
		"rollback off": {OutputRollbackOnDestContextEnableEpoch: 10},
	}
	for name, route := range qualSP219SRoutes() {
		t.Run(name, func(t *testing.T) {
			measured := map[string]map[string]qualSP219SRun{}
			for state, epochs := range states {
				measured[state] = map[string]qualSP219SRun{}
				for _, kind := range []string{"drwa", "native failure"} {
					counting := &qualSP219SCounting{flag: common.OutputRollbackOnDestContextFlag}
					ctx := qualSP218STxEpochs(t, kind == "drwa", nil, epochs, func(h common.EnableEpochsHandler) common.EnableEpochsHandler {
						counting.EnableEpochsHandler = h
						return counting
					})
					w := &qualSP218SWorld{drwa: ctx, native: qualSP218STxEpochs(t, false, nil, epochs, nil)}
					qualSP218SWorldSeed(t, w)
					require.Equal(t, state == "rollback on", ctx.EnableEpochsHandler.IsFlagEnabled(common.OutputRollbackOnDestContextFlag), state)
					vault := qualSP218SDeploy(t, ctx, "esdt/testdata/vault-0.41.2.wasm")
					forwarder := qualSP218SDeploy(t, ctx, "esdt/testdata/forwarder-raw.wasm")
					qualSP218SGive(t, ctx, vault, qualSP218SRegulated, 50)
					holders := func() [4]int64 {
						return [4]int64{qualSP218SToken(t, ctx, qualSP218SSender, qualSP218SRegulated), qualSP218SToken(t, ctx, vault, qualSP218SRegulated),
							qualSP218SToken(t, ctx, forwarder, qualSP218SRegulated), qualSP218SToken(t, ctx, qualSP218SReceiver, qualSP218SRegulated)}
					}
					egld := func() *big.Int {
						total := big.NewInt(0)
						for _, address := range [][]byte{qualSP218SSender, qualSP218SReceiver, qualSP218SRelayer, qualSP218SGuardian, qualSP218SOther, vault, forwarder} {
							total.Add(total, qualSP218SEGLD(t, ctx, address))
						}
						return total
					}
					amount := int64(10)
					if kind == "native failure" {
						amount = 1000 // more B than its holder has: the native failure of the same route
					}
					before, egldBefore := holders(), egld()
					ctx.TxsLogsProcessor.Clean()
					readsBefore := counting.reads.Load()
					run := qualSP219SRun{out: qualSP218SRun(t, ctx, route(vault, forwarder, qualSP218SRegulated, amount))}
					run.reads = counting.reads.Load() - readsBefore
					run.logs, run.holders, run.egld = qualSP219SLogs(ctx), holders(), egld()
					require.Equal(t, before, run.holders, "%s %s: B moves nowhere", state, kind)
					fees, ok := new(big.Int).SetString(run.out.fees, 10)
					require.True(t, ok)
					require.Zero(t, new(big.Int).Sub(egldBefore, run.egld).Cmp(fees), "%s %s: EGLD conserved - what left the accounts is the fee", state, kind)
					measured[state][kind] = run
					t.Logf("SP2-19_ROLLBACK %s | %s | %s | flag reads=%d code=%v err=%q fees=%s logs=%d %v", name, state, kind, run.reads, run.out.code, run.out.err, run.out.fees, len(run.logs), run.logs)
				}
			}
			// MEASURED (runs rb2): only the forwarder's async call reaches the
			// gated code - the VM reads the flag twice in every one of its four
			// runs; the transfer-and-execute and the vault's own send never read
			// it, so they do not depend on it.
			reads := map[string]int64{"(a) transfer-and-execute into the vault": 0, "(b) the vault sends it back": 0,
				"(c) the forwarder's async call to the vault": 2}[name]
			for state, kinds := range measured {
				for kind, run := range kinds {
					require.Equal(t, reads, run.reads, "%s %s: the VM's reads of the rollback flag", state, kind)
				}
			}
			on, off := measured["rollback on"]["drwa"], measured["rollback off"]["drwa"]
			// The denial with the rollback off leaves exactly what it leaves with
			// the rollback on: outcome, fee, logs and the whole state.
			require.Equal(t, on.out.code, off.out.code, "code")
			require.Equal(t, on.out.err, off.out.err, "error")
			require.Equal(t, on.out.fees, off.out.fees, "fee")
			require.Equal(t, on.logs, off.logs, "logs")
			require.Equal(t, on.out.root, off.out.root, "state")
			// And, with the rollback off, the native failure's outcome (R4's
			// comparison, its own measured exception for (c) kept).
			failure := measured["rollback off"]["native failure"]
			require.Equal(t, failure.out.code, off.out.code, "the native failure's code")
			require.Equal(t, failure.out.err, off.out.err, "the native failure's error")
		})
	}
}

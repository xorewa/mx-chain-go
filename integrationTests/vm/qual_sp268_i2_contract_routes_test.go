package vm

import (
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68 finding I2: behavioural receipts for the P17 tx_type_routes and
// vm_entry_sites rows that the existing receipts do not execute: the smart
// contract result routes (scProcessor.ProcessSmartContractResult), the inner
// user-transaction routes of relayed v1/v2 (txProcessor.processUserTx), and
// both smart-contract processors (process.go with SCProcessorV2 not yet
// active, processorV2.go once it is). Each regulated case leaves the
// regulated token where it was on the DRWA node while the node without DRWA
// moves it; each ordinary twin and each deployment commits exactly what the
// node without DRWA commits.

var qualSP268I2Processors = map[string]config.EnableEpochs{
	"v1": {RelayedTransactionsV1V2DisableEpoch: 1000, SCProcessorV2EnableEpoch: 1000},
	"v2": {RelayedTransactionsV1V2DisableEpoch: 1000},
}

type qualSP268I2World struct {
	*qualSP218SWorld
	vault, forwarder map[*VMTestContext][]byte
}

func qualSP268I2WorldNew(t *testing.T, epochs config.EnableEpochs) *qualSP268I2World {
	t.Helper()
	w := &qualSP268I2World{qualSP218SWorld: &qualSP218SWorld{drwa: qualSP218STxEpochs(t, true, nil, epochs, nil),
		native: qualSP218STxEpochs(t, false, nil, epochs, nil)}, vault: map[*VMTestContext][]byte{}, forwarder: map[*VMTestContext][]byte{}}
	qualSP218SWorldSeed(t, w.qualSP218SWorld)
	for _, ctx := range w.both() {
		w.vault[ctx] = qualSP218SDeploy(t, ctx, "esdt/testdata/vault-0.41.2.wasm")
		w.forwarder[ctx] = qualSP218SDeploy(t, ctx, "esdt/testdata/forwarder-raw.wasm")
		for _, token := range []string{qualSP218SRegulated, qualSP218SOrdinary} {
			qualSP218SGive(t, ctx, w.vault[ctx], token, 50)
			qualSP218SGive(t, ctx, w.forwarder[ctx], token, 50)
		}
	}
	return w
}

func (w *qualSP268I2World) holders(t *testing.T, ctx *VMTestContext, token string) [5]int64 {
	t.Helper()
	return [5]int64{qualSP218SToken(t, ctx, qualSP218SSender, token), qualSP218SToken(t, ctx, w.vault[ctx], token),
		qualSP218SToken(t, ctx, qualSP218SReceiver, token), qualSP218SToken(t, ctx, qualSP218SOther, token),
		qualSP218SToken(t, ctx, w.forwarder[ctx], token)}
}

func qualSP268I2Hex(value string) string { return hex.EncodeToString([]byte(value)) }

func qualSP268I2Amount(value int64) string { return hex.EncodeToString(big.NewInt(value).Bytes()) }

// A route applied to one node: it returns the outcome code and error text.
type qualSP268I2Route func(t *testing.T, w *qualSP268I2World, ctx *VMTestContext, token string) (vmcommon.ReturnCode, string)

func qualSP268I2Tx(build func(w *qualSP268I2World, ctx *VMTestContext, token string, nonce, relayerNonce uint64) *dataTransaction.Transaction) qualSP268I2Route {
	return func(t *testing.T, w *qualSP268I2World, ctx *VMTestContext, token string) (vmcommon.ReturnCode, string) {
		tx := build(w, ctx, token, qualSP218SNonce(t, ctx, qualSP218SSender), qualSP218SNonce(t, ctx, qualSP218SRelayer))
		outcome := qualSP268RunTx(t, ctx, tx)
		return outcome.code, outcome.err
	}
}

func qualSP268I2SCR(sender []byte, callType vmData.CallType, receiver func(w *qualSP268I2World, ctx *VMTestContext) []byte, data func(token string) string) qualSP268I2Route {
	return func(t *testing.T, w *qualSP268I2World, ctx *VMTestContext, token string) (vmcommon.ReturnCode, string) {
		ctx.CreateBlockStarted()
		code, err := ctx.ScProcessor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{
			Value: big.NewInt(0), SndAddr: sender, RcvAddr: receiver(w, ctx), Data: []byte(data(token)),
			PrevTxHash: []byte("sp268-i2-previous"), OriginalTxHash: []byte("sp268-i2-original"), OriginalSender: sender,
			GasLimit: 50_000_000, GasPrice: qualSP218SGasPrice, CallType: callType})
		_, commitErr := ctx.Accounts.Commit()
		require.NoError(t, commitErr)
		text := ""
		if err != nil {
			text = err.Error()
		}
		return code, text
	}
}

func qualSP268I2RetrieveFunds(w *qualSP268I2World, ctx *VMTestContext, token string, nonce uint64) *dataTransaction.Transaction {
	return &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: w.vault[ctx],
		GasPrice: qualSP218SGasPrice, GasLimit: 50_000_000, Data: []byte("retrieve_funds@" + qualSP268I2Hex(token) + "@@" + qualSP268I2Amount(10))}
}

var qualSP268I2MovingRoutes = map[string]qualSP268I2Route{
	// tx_type_routes shardProcess processTransaction SCInvoking; vm_entry_sites
	// executeSmartContractCall (process.go / processorV2.go).
	"tx/SCInvoking": qualSP268I2Tx(func(w *qualSP268I2World, ctx *VMTestContext, token string, nonce, _ uint64) *dataTransaction.Transaction {
		return qualSP268I2RetrieveFunds(w, ctx, token, nonce)
	}),
	// tx_type_routes shardProcess processUserTx SCInvoking, under both relayed wrappers.
	"relayed_v1/SCInvoking": qualSP268I2Tx(func(w *qualSP268I2World, ctx *VMTestContext, token string, nonce, relayerNonce uint64) *dataTransaction.Transaction {
		return qualSP268Wrappers["relayed_v1"](ctx, qualSP268I2RetrieveFunds(w, ctx, token, nonce), relayerNonce)
	}),
	"relayed_v2/SCInvoking": qualSP268I2Tx(func(w *qualSP268I2World, ctx *VMTestContext, token string, nonce, relayerNonce uint64) *dataTransaction.Transaction {
		return qualSP268Wrappers["relayed_v2"](ctx, qualSP268I2RetrieveFunds(w, ctx, token, nonce), relayerNonce)
	}),
	// tx_type_routes ProcessSmartContractResult BuiltInFunctionCall: a token
	// built-in arriving as a smart contract result (in this single-shard
	// harness the sender holds what it sends).
	"scr/BuiltInFunctionCall": qualSP268I2SCR(qualSP218SSender, vmData.DirectCall,
		func(*qualSP268I2World, *VMTestContext) []byte { return qualSP218SReceiver },
		func(token string) string {
			return core.BuiltInFunctionESDTTransfer + "@" + qualSP268I2Hex(token) + "@" + qualSP268I2Amount(10)
		}),
	// tx_type_routes ProcessSmartContractResult SCInvoking: a contract call
	// arriving as a smart contract result.
	"scr/SCInvoking": qualSP268I2SCR(qualSP218SOther, vmData.DirectCall,
		func(w *qualSP268I2World, ctx *VMTestContext) []byte { return w.vault[ctx] },
		func(token string) string {
			return "retrieve_funds@" + qualSP268I2Hex(token) + "@@" + qualSP268I2Amount(10)
		}),
	// wasm_vm_builtin_sites vmHost.callBuiltinFunction: a contract's
	// execute-on-destination-context call of a token built-in.
	"contract/ExecuteOnDestContextBuiltin": qualSP268I2Tx(func(w *qualSP268I2World, ctx *VMTestContext, token string, nonce, _ uint64) *dataTransaction.Transaction {
		return &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: w.forwarder[ctx],
			GasPrice: qualSP218SGasPrice, GasLimit: 50_000_000, Data: []byte("call_execute_on_dest_context@" + hex.EncodeToString(qualSP218SReceiver) +
				"@" + qualSP268I2Hex(core.BuiltInFunctionESDTTransfer) + "@" + qualSP268I2Hex(token) + "@" + qualSP268I2Amount(10))}
	}),
}

func TestQualSP268I2ContractAndResultRoutesDoNotMoveTheRegulatedToken(t *testing.T) {
	for processor, epochs := range qualSP268I2Processors {
		for name, route := range qualSP268I2MovingRoutes {
			processor, epochs, name, route := processor, epochs, name, route
			t.Run(processor+"/"+name, func(t *testing.T) {
				w := qualSP268I2WorldNew(t, epochs)
				before := w.holders(t, w.drwa, qualSP218SRegulated)
				code, text := route(t, w, w.drwa, qualSP218SRegulated)
				require.NotContains(t, text, vm.ErrDRWAExecution.Error(), "owner rule 77 A")
				require.Equal(t, before, w.holders(t, w.drwa, qualSP218SRegulated), "%s: the regulated token moves nowhere (code=%v err=%q)", name, code, text)
				nativeBefore := w.holders(t, w.native, qualSP218SRegulated)
				nativeCode, nativeText := route(t, w, w.native, qualSP218SRegulated)
				require.NotEqual(t, nativeBefore, w.holders(t, w.native, qualSP218SRegulated),
					"%s: the node without DRWA moves it (code=%v err=%q)", name, nativeCode, nativeText)

				o := qualSP268I2WorldNew(t, epochs)
				expectedCode, expectedText := route(t, o, o.native, qualSP218SOrdinary)
				actualCode, actualText := route(t, o, o.drwa, qualSP218SOrdinary)
				require.Equal(t, expectedCode, actualCode, name)
				require.Equal(t, expectedText, actualText, name)
				require.Equal(t, o.holders(t, o.native, qualSP218SOrdinary), o.holders(t, o.drwa, qualSP218SOrdinary), name)
				expectedRoot, err := o.native.Accounts.RootHash()
				require.NoError(t, err)
				actualRoot, err := o.drwa.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, expectedRoot, actualRoot, "%s: the ordinary twin commits the native state", name)
			})
		}
	}
}

// Deployment routes (tx_type_routes SCDeployment on processTransaction,
// processUserTx and ProcessSmartContractResult; vm_entry_sites
// doDeploySmartContract on both processors). A deployment carries no token
// transfer; the deployed contract's built-in calls are covered by the routes
// above. The DRWA node deploys exactly what the node without DRWA deploys, and
// the regulated token holdings are unchanged.
func TestQualSP268I2DeploymentRoutesKeepNativeOutcome(t *testing.T) {
	code, err := os.ReadFile("esdt/testdata/vault-0.41.2.wasm")
	require.NoError(t, err)
	deployData := strings.Join([]string{hex.EncodeToString(code), "0500", "0102"}, "@")
	deploy := func(nonce uint64) *dataTransaction.Transaction {
		return &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: CreateEmptyAddress(),
			GasPrice: qualSP218SGasPrice, GasLimit: 50_000_000, Data: []byte(deployData)}
	}
	routes := map[string]qualSP268I2Route{
		"tx/SCDeployment": qualSP268I2Tx(func(_ *qualSP268I2World, _ *VMTestContext, _ string, nonce, _ uint64) *dataTransaction.Transaction {
			return deploy(nonce)
		}),
		"relayed_v1/SCDeployment": qualSP268I2Tx(func(_ *qualSP268I2World, ctx *VMTestContext, _ string, nonce, relayerNonce uint64) *dataTransaction.Transaction {
			return qualSP268Wrappers["relayed_v1"](ctx, deploy(nonce), relayerNonce)
		}),
		"scr/SCDeployment": qualSP268I2SCR(qualSP218SOther, vmData.DirectCall,
			func(*qualSP268I2World, *VMTestContext) []byte { return CreateEmptyAddress() },
			func(string) string { return deployData }),
	}
	for processor, epochs := range qualSP268I2Processors {
		for name, route := range routes {
			processor, epochs, name, route := processor, epochs, name, route
			t.Run(processor+"/"+name, func(t *testing.T) {
				w := qualSP268I2WorldNew(t, epochs)
				before := w.holders(t, w.drwa, qualSP218SRegulated)
				expectedCode, expectedText := route(t, w, w.native, qualSP218SRegulated)
				actualCode, actualText := route(t, w, w.drwa, qualSP218SRegulated)
				t.Logf("%s/%s: code=%v err=%q", processor, name, actualCode, actualText)
				require.NotContains(t, actualText, vm.ErrDRWAExecution.Error(), "owner rule 77 A")
				require.Equal(t, expectedCode, actualCode, name)
				require.Equal(t, expectedText, actualText, name)
				expectedRoot, err := w.native.Accounts.RootHash()
				require.NoError(t, err)
				actualRoot, err := w.drwa.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, expectedRoot, actualRoot, "%s: the native deployment", name)
				require.Equal(t, before, w.holders(t, w.drwa, qualSP218SRegulated))
			})
		}
	}
}

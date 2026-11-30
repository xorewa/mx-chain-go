package vm

import (
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// R4 (CASE_LIST.md, dca0d106...): the async and contract routes that reach
// the regulated token, on the transaction world of qual_sp218_s_tx_world_
// test.go, with the upstream contracts of integrationTests/vm/esdt/testdata
// (vault-0.41.2.wasm, forwarder-raw.wasm), deployed alike on both nodes:
// (a) a transfer-and-execute of B into the vault;
// (b) the vault, holding B, asked to send B back (retrieve_funds);
// (c) the forwarder calling the vault asynchronously to send B back.
// On the DRWA node each is refused at the B effect - B moves on neither
// side - while on the node without DRWA the same calls move B. The ordinary
// token A takes the same routes on the DRWA node and moves.

func qualSP218SDeploy(t *testing.T, ctx *VMTestContext, path string) []byte {
	t.Helper()
	code, err := os.ReadFile(path)
	require.NoError(t, err)
	nonce := qualSP218SNonce(t, ctx, qualSP218SOther)
	address, err := ctx.BlockchainHook.NewAddress(qualSP218SOther, nonce, factory.WasmVirtualMachine)
	require.NoError(t, err)
	tx := &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SOther, RcvAddr: CreateEmptyAddress(),
		GasPrice: qualSP218SGasPrice, GasLimit: 50_000_000, Data: []byte(strings.Join([]string{hex.EncodeToString(code), "0500", "0102"}, "@"))}
	code2, err := ctx.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code2)
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
	return address
}

func qualSP218SGive(t *testing.T, ctx *VMTestContext, address []byte, token string, amount int64) {
	t.Helper()
	account, err := ctx.Accounts.LoadAccount(address)
	require.NoError(t, err)
	value, err := integrationtests.TestMarshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(amount)})
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+token), value))
	require.NoError(t, ctx.Accounts.SaveAccount(account))
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
}

func qualSP218SCall(receiver []byte, call string) func(uint64) *dataTransaction.Transaction {
	return func(nonce uint64) *dataTransaction.Transaction {
		return &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: receiver,
			GasPrice: qualSP218SGasPrice, GasLimit: 50_000_000, Data: []byte(call)}
	}
}

func TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken(t *testing.T) {
	h := func(s string) string { return hex.EncodeToString([]byte(s)) }
	n := func(v int64) string { return hex.EncodeToString(big.NewInt(v).Bytes()) }
	type contracts struct{ vault, forwarder []byte }
	routes := map[string]func(c contracts, token string, amount int64) func(uint64) *dataTransaction.Transaction{
		"(a) transfer-and-execute into the vault": func(c contracts, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(c.vault, core.BuiltInFunctionESDTTransfer+"@"+h(token)+"@"+n(amount)+"@"+h("accept_funds"))
		},
		"(b) the vault sends it back": func(c contracts, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(c.vault, "retrieve_funds@"+h(token)+"@@"+n(amount))
		},
		"(c) the forwarder's async call to the vault": func(c contracts, token string, amount int64) func(uint64) *dataTransaction.Transaction {
			return qualSP218SCall(c.forwarder, "forward_async_call@"+hex.EncodeToString(c.vault)+"@"+h("retrieve_funds")+"@"+h(token)+"@@"+n(amount))
		},
	}
	for name, route := range routes {
		t.Run(name, func(t *testing.T) {
			deployed := map[*VMTestContext]contracts{}
			world := func() *qualSP218SWorld {
				w := qualSP218SWorldNew(t)
				for _, ctx := range w.both() {
					c := contracts{vault: qualSP218SDeploy(t, ctx, "esdt/testdata/vault-0.41.2.wasm"), forwarder: qualSP218SDeploy(t, ctx, "esdt/testdata/forwarder-raw.wasm")}
					for _, token := range []string{qualSP218SRegulated, qualSP218SOrdinary} {
						qualSP218SGive(t, ctx, c.vault, token, 50)
					}
					deployed[ctx] = c
				}
				return w
			}
			w := world()
			holders := func(ctx *VMTestContext, token string) [4]int64 {
				c := deployed[ctx]
				return [4]int64{qualSP218SToken(t, ctx, qualSP218SSender, token), qualSP218SToken(t, ctx, c.vault, token),
					qualSP218SToken(t, ctx, c.forwarder, token), qualSP218SToken(t, ctx, qualSP218SReceiver, token)}
			}
			before := holders(w.drwa, qualSP218SRegulated)
			refused := qualSP218SRun(t, w.drwa, route(deployed[w.drwa], qualSP218SRegulated, 10))
			require.Equal(t, before, holders(w.drwa, qualSP218SRegulated), "%s: B moves nowhere on the DRWA node (code=%v err=%q)", name, refused.code, refused.err)
			nativeBefore := holders(w.native, qualSP218SRegulated)
			native := qualSP218SRun(t, w.native, route(deployed[w.native], qualSP218SRegulated, 10))
			require.NotEqual(t, nativeBefore, holders(w.native, qualSP218SRegulated), "%s: on the node without DRWA B moves (code=%v err=%q)", name, native.code, native.err)
			aBefore := holders(w.drwa, qualSP218SOrdinary)
			ordinary := qualSP218SRun(t, w.drwa, route(deployed[w.drwa], qualSP218SOrdinary, 10))
			require.NotEqual(t, aBefore, holders(w.drwa, qualSP218SOrdinary), "%s: A moves on the DRWA node (code=%v err=%q)", name, ordinary.code, ordinary.err)
			// The native failure of the same route in the same pre-state (a fresh
			// world): more B than its holder has, on the node without DRWA.
			fresh := world()
			failure := qualSP218SRun(t, fresh.native, route(deployed[fresh.native], qualSP218SRegulated, 1000))
			t.Logf("SP2-18 R4 %s: native FAILURE code=%v err=%q fees=%s", name, failure.code, failure.err, failure.fees)
			require.Equal(t, failure.code, refused.code, "%s: the same outcome as a native failure", name)
			require.Equal(t, failure.err, refused.err, name)
			if name == "(c) the forwarder's async call to the vault" {
				// MEASURED (runs p3-p5 of the record): the async call's error
				// text is handed to the forwarder's callback as an argument and
				// logged - "DRWA regulated token: public native operation
				// denied: ESDTTransfer" (66 bytes) against the native failure's
				// "insufficient funds" (18 bytes). The DRWA run pays 3,360 more
				// (336 gas at this gas price). The callback's arguments are the
				// only difference seen between the two runs; that the fee
				// follows the text's length is inferred from this one pair,
				// not shown with a second length. Outcome and refund path are
				// the native ones.
				fee := func(s string) int64 { v, ok := new(big.Int).SetString(s, 10); require.True(t, ok); return v.Int64() }
				require.EqualValues(t, 3_360, fee(refused.fees)-fee(failure.fees), name)
			} else {
				require.Equal(t, failure.fees, refused.fees, "%s: the same fee and refund as a native failure", name)
			}
			t.Logf("SP2-18 R4 %s: B on DRWA code=%v err=%q fees=%s; B native code=%v fees=%s %v->%v; A on DRWA code=%v %v->%v", name,
				refused.code, refused.err, refused.fees, native.code, native.fees, nativeBefore, holders(w.native, qualSP218SRegulated),
				ordinary.code, aBefore, holders(w.drwa, qualSP218SOrdinary))
		})
	}
}

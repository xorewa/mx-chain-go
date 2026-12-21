package vm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// Sweep S2 (18 Dec), route 5, the SOURCE half of the forged terminal-name
// result: an ordinary user transaction calls an ordinary contract on shard 0
// (forwarder-raw, the upstream test contract), and the contract sends a
// cross-shard call to a contract address on shard 1 whose function name is
// one of the two reserved DRWA terminal discriminators
// (process/drwa/nativeDirectFTTerminalPhysical.go L16-17). The node is the
// DRWA shard node of this package (qualSP218STxWith: the production
// built-in admission on the hook, enforced at every coordinate).
//
// Nothing on the source refuses the name: the function is not a built-in
// here, so vm-go creates the output transfer (vm-go v1.5.52 async call /
// baseOps.go L860-897), and processorV2 keeps a result to a contract address
// (isInformativeTxHandler, processV2.go L561-563). The user transaction ends
// Ok and the shard emits a result whose Data starts with the reserved name,
// sender the contract, receiver the shard-1 address. The DESTINATION half is
// factory/processing qual_claude_s2_forged_terminal_destination_test.go.
func TestQualClaudeS2ContractEmitsReservedTerminalNameCrossShard(t *testing.T) {
	for _, name := range []string{"DRWASettlementReceipt", "DRWARefundEnvelope", "ordinaryEndpoint"} {
		t.Run(name, func(t *testing.T) {
			world := qualSP218SWorldNew(t)
			ctx := world.drwa
			forwarder := qualSP218SDeploy(t, ctx, "esdt/testdata/forwarder-raw.wasm")
			target := bytes.Repeat([]byte{0}, 32)
			copy(target, forwarder)
			target[len(target)-1] ^= 0x01 // another contract-format address
			shards, ok := ctx.ShardCoordinator.(*testscommon.ShardsCoordinatorMock)
			require.True(t, ok)
			shards.ComputeIdCalled = func(address []byte) uint32 {
				if bytes.Equal(address, target) {
					return 1
				}
				return 0
			}
			ctx.CleanIntermediateTransactions(t)
			out := qualSP218SRun(t, ctx, qualSP218SCall(forwarder,
				"forward_async_call@"+hex.EncodeToString(target)+"@"+hex.EncodeToString([]byte(name))+"@00"))
			t.Logf("source: code=%v err=%q", out.code, out.err)
			require.Equal(t, vmcommon.Ok, out.code)
			require.Empty(t, out.err)
			var found *smartContractResult.SmartContractResult
			for _, handler := range ctx.GetIntermediateTransactions(t) {
				scr, isSCR := handler.(*smartContractResult.SmartContractResult)
				if isSCR && bytes.Equal(scr.RcvAddr, target) {
					require.Nil(t, found, "one result to the target")
					found = scr
				}
			}
			require.NotNil(t, found, "the source shard emits the cross-shard result")
			t.Logf("emitted: snd=%s rcv=%s callType=%v value=%s gas=%d data=%q", hex.EncodeToString(found.SndAddr),
				hex.EncodeToString(found.RcvAddr), found.CallType, found.Value, found.GasLimit, found.Data)
			require.Equal(t, forwarder, found.SndAddr)
			require.Equal(t, vmData.AsynchronousCall, found.CallType)
			require.True(t, bytes.HasPrefix(found.Data, []byte(name+"@")), "the reserved name is the result's function")
		})
	}
}

// Sweep S2, follow-up: can a RELAYED transaction produce, at the destination,
// a user->user, DirectCall, zero-value result with free Data? Relayed v1 and
// v2 are enabled here (RelayedTransactionsV1V2DisableEpoch beyond the test,
// as qualSP268World). The inner user transaction is a cross-shard move of
// zero value whose data names a reserved terminal; the relayer's shard
// executes it as the native user transaction of the envelope
// (process/transaction/shardProcess.go processUserTx L964-1097) and, on
// success, forwards the result makeSCRFromUserTx built from it (L1083-1086,
// L1100-1124: SndAddr = inner sender, RcvAddr = inner receiver, Data = inner
// data, Value = inner value, CallType DirectCall). Relayed v3 has no inner
// result: the transaction itself crosses as a transaction, never as a result.
func TestQualClaudeS2RelayedUserToUserResultWithFreeData(t *testing.T) {
	name := "DRWASettlementReceipt"
	for _, wrapper := range []string{"relayed_v1", "relayed_v2", "relayed_v3"} {
		t.Run(wrapper, func(t *testing.T) {
			w := qualSP268World(t)
			ctx := w.drwa
			shards, ok := ctx.ShardCoordinator.(*testscommon.ShardsCoordinatorMock)
			require.True(t, ok)
			shards.ComputeIdCalled = func(address []byte) uint32 {
				if bytes.Equal(address, qualSP218SReceiver) {
					return 1
				}
				return 0
			}
			inner := &dataTransaction.Transaction{Nonce: qualSP218SNonce(t, ctx, qualSP218SSender), Value: big.NewInt(0),
				SndAddr: qualSP218SSender, RcvAddr: qualSP218SReceiver, GasPrice: qualSP218SGasPrice, GasLimit: 1_000_000,
				Data: []byte(name + "@00")}
			tx := qualSP268Wrappers[wrapper](ctx, inner, qualSP218SNonce(t, ctx, qualSP218SRelayer))
			ctx.CleanIntermediateTransactions(t)
			out := qualSP268RunTx(t, ctx, tx)
			t.Logf("%s: code=%v err=%q", wrapper, out.code, out.err)
			var found *smartContractResult.SmartContractResult
			for _, handler := range ctx.GetIntermediateTransactions(t) {
				scr, isSCR := handler.(*smartContractResult.SmartContractResult)
				if isSCR && bytes.HasPrefix(scr.Data, []byte(name)) {
					found = scr
				}
			}
			if wrapper == "relayed_v3" {
				require.Nil(t, found, "relayed v3 crosses as a transaction, not as a result")
				return
			}
			require.Equal(t, vmcommon.Ok, out.code, out.err)
			require.NotNil(t, found, "the relayer's shard forwards the inner user transaction as a result")
			t.Logf("emitted: snd=%s rcv=%s callType=%v value=%s relayer=%s data=%q", hex.EncodeToString(found.SndAddr),
				hex.EncodeToString(found.RcvAddr), found.CallType, found.Value, hex.EncodeToString(found.RelayerAddr), found.Data)
			require.Equal(t, qualSP218SSender, found.SndAddr)
			require.Equal(t, qualSP218SReceiver, found.RcvAddr)
			require.Equal(t, vmData.DirectCall, found.CallType)
			require.Zero(t, found.Value.Sign())
			require.Equal(t, []byte(name+"@00"), found.Data)
		})
	}
}

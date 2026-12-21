package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
)

// Owner entry 337, item 1 (OWNER_DECISIONS.md, 2026-12-19): ACCEPTED as an
// approved non-DRWA deviation, to be qualified separately under Plan L528,
// that a transaction using DRWASupplyChange, DRWASetEligibilityDecision or
// DRWASetFinancialCrimeDecision with a well-formed DRWA record for an
// unregistered token is counted at its full gas limit in block accounting,
// while its own outcome stays identical to upstream. Affected fields, as
// accepted: the proposal gas limits (V3 and the V2 receiver-shard check),
// the committed V3 ExecutionResult GasUsed, the outport header gas figures,
// V2 packing and V2 scheduling of such a contract call.
//
// This qualification set pins that residual exactly, so that any widening
// fails:
//   - the set of transactions whose block-accounting classification
//     (state-free) differs from upstream's is exactly the set of calls whose
//     function is an installed original and whose payload is a well-formed
//     record naming a token; for every other transaction it is upstream's;
//   - for that set, the per-transaction (execution) classification is
//     upstream's unless the named token is a registry member (or the
//     registry is unresolved), so the transaction's own outcome is
//     upstream's (pinned end to end by
//     TestQualClaudeSixEPrimeOrdinaryOperationsAreUpstreamIdentical);
//   - the block-accounting difference is exactly: the gas counted
//     (gasComputation.ComputeGasProvidedByTx, which feeds the V3 proposal
//     limits, the V2 bandwidth packing at transactions.go:2004 and
//     gasTracker.go:141, the gas provided behind ExecutionResult.GasUsed and
//     the outport header gas) becomes the full gas limit where upstream
//     counts move-balance gas; the V2 receiver-shard check
//     (coordinator/process.go:1703-1709) counts gasLimit - moveGas instead of
//     moveGas for a user receiver; and V2 scheduling
//     (preprocess/transactionsV2.go:596-606, 754-757: SCDeployment or
//     SCInvoking at destination) no longer treats a contract call carrying
//     such a record as a smart-contract call. Nothing else differs.

func TestQualClaudeSixEPrimeApprovedResidualIsExact(t *testing.T) {
	e := newQualSixEWorld(t)
	// Two shards, so that cross-shard user and contract receivers are
	// classified as upstream classifies them.
	shards, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	esdt, err := parsers.NewESDTTransferParser(e.w.setup.codec.marshaller)
	require.NoError(t, err)
	upstream, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: qualNativeHexConverter, ShardCoordinator: shards, BuiltInFunctions: e.container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdt, EnableEpochsHandler: e.flags,
	})
	require.NoError(t, err)
	wrapped, err := NewNativeCarrierTxTypes(upstream, e.container)
	require.NoError(t, err)
	require.NoError(t, wrapped.(*nativeCarrierTxTypes).BindNativeOriginals(e.selector(qualSixRegistered([]byte(qualSixERegistered)))))
	execution, stateFree := wrapped, wrapped.(*nativeCarrierTxTypes).StateFree()

	inShard := func(shard uint32, contract bool, seed byte) []byte {
		for i := 0; i < 256; i++ {
			address := bytes.Repeat([]byte{seed}, 32)
			if contract {
				copy(address, make([]byte, 8))
				address[8], address[9] = 0x05, 0x00
			}
			address[31] = byte(i)
			if shards.ComputeId(address) == shard {
				return address
			}
		}
		t.Fatal("no address")
		return nil
	}
	sender := inShard(0, false, 0x11)
	receivers := map[string][]byte{
		"self": sender, "user-intra": inShard(0, false, 0x22), "user-cross": inShard(1, false, 0x23),
		"contract-intra": inShard(0, true, 0x24), "contract-cross": inShard(1, true, 0x25),
	}
	moveGas := func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + 1_500*uint64(len(tx.GetData())) }
	fees := &economicsmocks.EconomicsHandlerMock{ComputeGasLimitCalled: moveGas}
	gasOf := func(classifier process.TxTypeHandler, tx *nativeTx.Transaction, receiverShard uint32) [2]uint64 {
		gas, gasErr := preprocess.NewGasComputation(fees, classifier, e.flags)
		require.NoError(t, gasErr)
		senderGas, receiverGas, gasErr := gas.ComputeGasProvidedByTx(0, receiverShard, tx)
		require.NoError(t, gasErr)
		return [2]uint64{senderGas, receiverGas}
	}
	// coordinator/process.go:1703-1709, the V2 receiver-shard gas of a
	// cross-shard miniblock transaction.
	receiverCheck := func(classifier process.TxTypeHandler, tx *nativeTx.Transaction) uint64 {
		_, destination, _ := classifier.ComputeTransactionType(tx)
		if destination == process.MoveBalance {
			return moveGas(tx)
		}
		return tx.GasLimit - moveGas(tx)
	}
	// transactionsV2.go:596-597 and 754-756.
	scheduledAsContractCall := func(classifier process.TxTypeHandler, tx *nativeTx.Transaction) bool {
		_, destination, _ := classifier.ComputeTransactionType(tx)
		return destination == process.SCDeployment || destination == process.SCInvoking
	}

	residual, other := 0, 0
	for _, p := range e.payloads(t) {
		function, _, _ := bytes.Cut([]byte(p.data), []byte{'@'})
		_, original := func() (any, bool) {
			installed, getErr := e.container.Get(string(function))
			if getErr != nil {
				return nil, false
			}
			_, ok := installed.(NativeOriginal)
			return installed, ok
		}()
		inResidual := original && p.names && p.token == qualSixEOrdinary
		registered := original && p.names && p.token == qualSixERegistered
		for label, receiver := range receivers {
			tx := &nativeTx.Transaction{Nonce: 1, SndAddr: bytes.Clone(sender), RcvAddr: bytes.Clone(receiver), Value: big.NewInt(0),
				GasPrice: 1, GasLimit: 5_000_000, Data: []byte(p.data)}
			receiverShard := shards.ComputeId(receiver)
			name := fmt.Sprintf("%s/%s", p.label, label)
			up := qualSixEClassify(upstream, tx)
			free := qualSixEClassify(stateFree, tx)
			exec := qualSixEClassify(execution, tx)

			// The per-transaction classification: upstream's, except for a
			// record naming a registered token (a regulated operation).
			if registered {
				require.Equal(t, qualSixEBuiltIn, exec, name)
			} else {
				require.Equal(t, up, exec, "per transaction upstream-identical: %s", name)
			}
			// The block-accounting classification differs from upstream's
			// exactly on the named originals.
			if original && p.names {
				require.Equal(t, qualSixEBuiltIn, free, name)
			} else {
				require.Equal(t, up, free, "no widening of the block-accounting difference: %s", name)
				require.Equal(t, gasOf(upstream, tx, receiverShard), gasOf(stateFree, tx, receiverShard), name)
				other++
				continue
			}
			if !inResidual {
				continue
			}
			residual++
			// The accepted residual, exactly.
			limit, move := tx.GasLimit, moveGas(tx)
			counted, upstreamGas := gasOf(stateFree, tx, receiverShard), gasOf(upstream, tx, receiverShard)
			require.Equal(t, [2]uint64{limit, limit}, counted, "the block counts the full gas limit: %s", name)
			switch {
			case up.destination == process.MoveBalance:
				require.Equal(t, [2]uint64{move, move}, upstreamGas, name)
			case up.sender == process.MoveBalance && up.destination == process.SCInvoking:
				// A cross-shard contract call: upstream counts the move
				// gas in the sender shard (gasComputation.go:383-389).
				require.Equal(t, [2]uint64{move, limit}, upstreamGas, name)
			default:
				require.Equal(t, [2]uint64{limit, limit}, upstreamGas, "an intra-shard contract call: no difference: %s", name)
			}
			if up.destination == process.MoveBalance {
				require.Equal(t, move, receiverCheck(upstream, tx), name)
				require.Equal(t, limit-move, receiverCheck(stateFree, tx), "V2 receiver-shard check: %s", name)
			} else {
				require.Equal(t, receiverCheck(upstream, tx), receiverCheck(stateFree, tx), name)
			}
			require.Equal(t, up.destination == process.SCInvoking, scheduledAsContractCall(upstream, tx), name)
			require.False(t, scheduledAsContractCall(stateFree, tx), "V2 scheduling: %s", name)
		}
	}
	// Three originals x one unregistered-token record x five receivers.
	require.Equal(t, 15, residual, "the residual's exact size")
	require.Positive(t, other)
	t.Logf("residual transactions=%d, unaffected=%d", residual, other)
}

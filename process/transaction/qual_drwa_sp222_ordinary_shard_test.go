package transaction_test

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/mock"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Exact ordinary accounting observations captured by executing pinned upstream 5123176d1f.
var qualFresh19SP222UpstreamAccounting = map[string]string{
	"same_shard":         `same_shard|0|79|5|25|0|6|0|15|0ab03ee57f8e1ae8be36d1643c8e772d67d6221f581b3195c9259d747a4ac94a|["load sender" "load receiver" "save sender:94:4" "save sender:79:5" "payable" "save receiver:25:0" "fee" "hash"]`,
	"source_shard":       `source_shard|0|79|5|10|0|6|0|15|688e07099e599f63ccc958997fa546252e7c26055cc011e6632374346fc76fca|["load sender" "save sender:94:4" "save sender:79:5" "payable" "fee" "hash"]`,
	"destination_shard":  `destination_shard|0|100|4|25|0|0|0|15|688e07099e599f63ccc958997fa546252e7c26055cc011e6632374346fc76fca|["load receiver" "payable" "save receiver:25:0" "fee" "hash"]`,
	"same_shard_surplus": `same_shard_surplus|0|79|5|25|0|6|4|15|be45436a1a1c4eef773a8dadfcc474a23031cd48a792b3d6175630f2792dd686|["load sender" "load receiver" "save sender:94:4" "save sender:79:5" "payable" "save receiver:25:0" "receipt" "fee" "hash"]`,
	"same_account":       `same_account|0|94|5|94|5|6|0|15|cec3e01ac26da906b22a24c8d7fe1ad8f807d0cae2ab74ea9e831f91bbccc106|["load sender" "save sender:94:4" "save sender:79:5" "payable" "save sender:94:5" "fee" "hash"]`,
	"zero_value":         `zero_value|0|94|5|10|0|6|0|0|c7999b6798db96309eba32460665aa7e52848941f32a6d4d1efb632fa9354225|["load sender" "load receiver" "save sender:94:4" "save sender:94:5" "payable" "save receiver:10:0" "fee" "hash"]`,
}

// INV-0: ordinary transfer persistence and output ordering follow the pinned
// upstream move-balance path. The accounts and observers are in-memory only.
func TestQualSP222OrdinaryShardAccounting(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		self, destination                           uint32
		provided                                    uint64
		senderBalance, receiverBalance, fee, refund int64
		senderNonce, receiverNonce                  uint64
		value                                       int64
		sameAccount                                 bool
		trace                                       []string
	}{
		{"same_shard", 1, 1, 3, 79, 25, 6, 0, 5, 0, 15, false, []string{"load sender", "load receiver", "save sender:94:4", "save sender:79:5", "payable", "save receiver:25:0", "fee", "hash"}},
		{"source_shard", 1, 2, 3, 79, 10, 6, 0, 5, 0, 15, false, []string{"load sender", "save sender:94:4", "save sender:79:5", "payable", "fee", "hash"}},
		{"destination_shard", 2, 2, 3, 100, 25, 0, 0, 4, 0, 15, false, []string{"load receiver", "payable", "save receiver:25:0", "fee", "hash"}},
		{"same_shard_surplus", 1, 1, 5, 79, 25, 6, 4, 5, 0, 15, false, []string{"load sender", "load receiver", "save sender:94:4", "save sender:79:5", "payable", "save receiver:25:0", "receipt", "fee", "hash"}},
		{"same_account", 1, 1, 3, 94, 94, 6, 0, 5, 5, 15, true, []string{"load sender", "save sender:94:4", "save sender:79:5", "payable", "save sender:94:5", "fee", "hash"}},
		{"zero_value", 1, 1, 3, 94, 10, 6, 0, 5, 0, 0, false, []string{"load sender", "load receiver", "save sender:94:4", "save sender:94:5", "payable", "save receiver:10:0", "fee", "hash"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiverByte := byte(5)
			if tc.destination == 2 {
				receiverByte = 2
			}
			if tc.sameAccount {
				receiverByte = 1
			}
			tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{receiverByte}, 32), Value: big.NewInt(tc.value), Nonce: 4, GasLimit: tc.provided, GasPrice: 2}
			args := createArgsForTxProcessor()
			shards, err := sharding.NewMultiShardCoordinator(3, tc.self)
			require.NoError(t, err)
			require.Equal(t, uint32(1), shards.ComputeId(tx.SndAddr))
			require.Equal(t, tc.destination, shards.ComputeId(tx.RcvAddr))
			args.ShardCoordinator = shards
			esdtParser, err := parsers.NewESDTTransferParser(args.Marshalizer)
			require.NoError(t, err)
			classifier, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
				PubkeyConverter: args.PubkeyConv, ShardCoordinator: shards,
				BuiltInFunctions: builtInFunctions.NewBuiltInFunctionContainer(), ArgumentParser: parsers.NewCallArgsParser(),
				ESDTTransferParser: esdtParser, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTMetadataContinuousCleanupFlag),
			})
			require.NoError(t, err)
			kind, destinationKind, relayed := classifier.ComputeTransactionType(tx)
			require.Equal(t, process.MoveBalance, kind)
			require.Equal(t, process.MoveBalance, destinationKind)
			require.False(t, relayed)
			args.TxTypeHandler = classifier

			sender, receiver := createUserAcc(tx.SndAddr), createUserAcc(tx.RcvAddr)
			sender.IncreaseNonce(4)
			require.NoError(t, sender.AddToBalance(big.NewInt(100)))
			if tc.sameAccount {
				receiver = sender
			} else {
				require.NoError(t, receiver.AddToBalance(big.NewInt(10)))
			}
			accounts := createAccountStub(tx.SndAddr, tx.RcvAddr, sender, receiver)
			var trace []string
			var feeObserved, refundObserved int64
			accounts.LoadAccountCalled = func(address []byte) (vmcommon.AccountHandler, error) {
				if bytes.Equal(address, tx.SndAddr) {
					trace = append(trace, "load sender")
					require.Equal(t, uint32(1), tc.self)
					return sender, nil
				}
				require.Equal(t, tx.RcvAddr, address)
				require.Equal(t, tc.destination, tc.self)
				trace = append(trace, "load receiver")
				return receiver, nil
			}
			accounts.SaveAccountCalled = func(account vmcommon.AccountHandler) error {
				user, ok := account.(state.UserAccountHandler)
				require.True(t, ok)
				name := "receiver"
				if user == sender {
					name = "sender"
				} else {
					require.Same(t, receiver, user)
				}
				trace = append(trace, fmt.Sprintf("save %s:%s:%d", name, user.GetBalance(), user.GetNonce()))
				return nil
			}
			args.Accounts = accounts
			wantHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
			require.NoError(t, err)
			accounts.SetTxHashForLatestStateAccessesCalled = func(hash []byte) {
				require.Equal(t, wantHash, hash)
				trace = append(trace, "hash")
			}
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				CheckValidityTxValuesCalled: func(input data.TransactionWithFeeHandler) error { require.Same(t, tx, input); return nil },
				ComputeGasLimitCalled:       func(input data.TransactionWithFeeHandler) uint64 { require.Same(t, tx, input); return 3 },
				ComputeMoveBalanceFeeCalled: func(input data.TransactionWithFeeHandler) *big.Int { require.Same(t, tx, input); return big.NewInt(6) },
				ComputeTxFeeCalled: func(input data.TransactionWithFeeHandler) *big.Int {
					require.Same(t, tx, input)
					return new(big.Int).SetUint64(input.GetGasLimit() * input.GetGasPrice())
				},
			}
			args.ScProcessor = &testscommon.SCProcessorMock{IsPayableCalled: func(snd, rcv []byte) (bool, error) {
				require.Equal(t, tx.SndAddr, snd)
				require.Equal(t, tx.RcvAddr, rcv)
				trace = append(trace, "payable")
				return true, nil
			}}
			args.ReceiptForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(items []data.TransactionHandler, key []byte) error {
				require.Positive(t, tc.refund)
				require.Len(t, items, 1)
				rpt, ok := items[0].(*receipt.Receipt)
				require.True(t, ok)
				require.Equal(t, big.NewInt(tc.refund), rpt.Value)
				require.Equal(t, tx.SndAddr, rpt.SndAddr)
				require.Equal(t, []byte("refundedGas"), rpt.Data)
				require.Equal(t, wantHash, rpt.TxHash)
				require.Equal(t, wantHash, key)
				refundObserved = rpt.Value.Int64()
				trace = append(trace, "receipt")
				return nil
			}}
			args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(cost, devFee *big.Int, hash []byte) {
				require.Equal(t, big.NewInt(tc.fee), cost)
				require.Equal(t, big.NewInt(0), devFee)
				require.Equal(t, wantHash, hash)
				feeObserved = cost.Int64()
				trace = append(trace, "fee")
			}}
			processor, err := txproc.NewTxProcessor(args)
			require.NoError(t, err)
			code, err := processor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			require.Equal(t, tc.trace, trace)
			require.Equal(t, big.NewInt(tc.senderBalance), sender.GetBalance())
			require.Equal(t, tc.senderNonce, sender.GetNonce())
			require.Equal(t, big.NewInt(tc.receiverBalance), receiver.GetBalance())
			require.Equal(t, tc.receiverNonce, receiver.GetNonce())
			require.Equal(t, tc.fee, feeObserved)
			require.Equal(t, tc.refund, refundObserved)
			observation := fmt.Sprintf("%s|%d|%s|%d|%s|%d|%d|%d|%s|%x|%q", tc.name, code, sender.GetBalance(), sender.GetNonce(), receiver.GetBalance(), receiver.GetNonce(), feeObserved, refundObserved, tx.Value, wantHash, trace)
			require.Equal(t, qualFresh19SP222UpstreamAccounting[tc.name], observation)
			t.Logf("SP222_ACCOUNTING=%s", observation)
		})
	}
}

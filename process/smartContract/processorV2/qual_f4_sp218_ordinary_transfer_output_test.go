package processorV2

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary native token transfer outputs retain their ordered transfer data.
// The actual SCR producer distinguishes a plain transfer back to the caller
// from a transfer that includes an ordinary application endpoint, without
// asserting delivery, settlement, or canonical execution.
func TestQualF4SP218OrdinaryTransferOutputData(t *testing.T) {
	contract := func(tag, shard byte) []byte {
		addr := make([]byte, 32)
		addr[8], addr[10], addr[31] = 5, tag, shard
		require.True(t, core.IsSmartContractAddress(addr))
		return addr
	}
	caller, callee := contract(1, 1), contract(2, 0)
	ft, nft := []byte("SAMPLE-abcdef"), []byte("ART-abcdef")
	tests := []struct {
		name, function string
		args           [][]byte
		tokens         [][]byte
		nonces         []uint64
		amounts        []int64
	}{
		{"fungible", core.BuiltInFunctionESDTTransfer, [][]byte{ft, {7}}, [][]byte{ft}, []uint64{0}, []int64{7}},
		{"ordered-mixed", core.BuiltInFunctionMultiESDTNFTTransfer, [][]byte{{2}, ft, {0}, {7}, nft, {1}, {1}}, [][]byte{ft, nft}, []uint64{0, 1}, []int64{7, 1}},
	}
	for _, tc := range tests {
		for _, withApplication := range []bool{false, true} {
			name := tc.name + "/transfer-only"
			if withApplication {
				name = tc.name + "/application"
			}
			t.Run(name, func(t *testing.T) {
				arguments := createMockSmartContractProcessorArguments()
				arguments.ArgsParser = smartContract.NewArgumentParser()
				arguments.Marshalizer, arguments.Hasher = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
				arguments.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepReturnDataOnAsyncTransferCallbackFlag)
				shards := mock.NewMultiShardsCoordinatorMock(2)
				shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
				arguments.ShardCoordinator = shards
				sc, err := NewSmartContractProcessorV2(arguments)
				require.NoError(t, err)

				callArgs := append([][]byte(nil), tc.args...)
				if withApplication {
					callArgs = append(callArgs, []byte("accept"), []byte("invoice"))
				}
				parts := []string{tc.function}
				for _, arg := range callArgs {
					parts = append(parts, hex.EncodeToString(arg))
				}
				payload := []byte(strings.Join(parts, "@"))
				parsed, err := sc.getESDTParsedTransfers(callee, caller, payload)
				require.NoError(t, err)
				require.Equal(t, caller, parsed.RcvAddr)
				require.Len(t, parsed.ESDTTransfers, len(tc.tokens))
				for i, transfer := range parsed.ESDTTransfers {
					require.Equal(t, tc.tokens[i], transfer.ESDTTokenName)
					require.Equal(t, tc.nonces[i], transfer.ESDTTokenNonce)
					require.Equal(t, big.NewInt(tc.amounts[i]), transfer.ESDTValue)
				}
				if withApplication {
					require.Equal(t, "accept", parsed.CallFunction)
					require.Equal(t, [][]byte{[]byte("invoice")}, parsed.CallArgs)
				} else {
					require.Empty(t, parsed.CallFunction)
					require.Empty(t, parsed.CallArgs)
				}
				require.Equal(t, !withApplication, sc.isTransferWithNoAdditionalData(callee, caller, payload))

				hash := arguments.Hasher.Compute("ordinary incoming call")
				origin := arguments.Hasher.Compute("ordinary original transaction")
				incoming := &smartContractResult.SmartContractResult{
					SndAddr: caller, RcvAddr: callee, Value: big.NewInt(0), GasPrice: 2,
					CallType: vmData.AsynchronousCall, OriginalSender: caller, OriginalTxHash: origin,
				}
				out := &vmcommon.OutputAccount{
					Address: caller, Nonce: 8,
					OutputTransfers: []vmcommon.OutputTransfer{{
						Index: 1, SenderAddress: callee, Value: big.NewInt(0), GasLimit: 100,
						CallType: vmData.DirectCall, Data: payload,
					}},
				}
				input := &vmcommon.VMInput{
					CallType:       vmData.AsynchronousCall,
					AsyncArguments: &vmcommon.AsyncArguments{CallID: []byte("ordinary-call"), CallerCallID: []byte("ordinary-caller")},
				}
				vmOutput := &vmcommon.VMOutput{
					ReturnCode: vmcommon.Ok, GasRemaining: 20, ReturnData: [][]byte{[]byte("receipt")},
					OutputAccounts: map[string]*vmcommon.OutputAccount{string(caller): out},
				}
				callback, results := sc.createSmartContractResults(input, vmOutput, out, incoming, hash)
				require.Equal(t, !withApplication, callback)
				require.Len(t, results, 1)
				require.Equal(t, uint32(1), results[0].index)
				result, ok := results[0].result.(*smartContractResult.SmartContractResult)
				require.True(t, ok)
				require.Equal(t, caller, result.RcvAddr)
				require.Equal(t, callee, result.SndAddr)
				require.Equal(t, uint64(8), result.Nonce)
				require.Equal(t, big.NewInt(0), result.Value)
				require.Equal(t, uint64(2), result.GasPrice)
				require.Equal(t, hash, result.PrevTxHash)
				require.Equal(t, origin, result.OriginalTxHash)
				require.Equal(t, caller, result.OriginalSender)
				if withApplication {
					require.Equal(t, vmData.DirectCall, result.CallType)
					require.Equal(t, uint64(100), result.GasLimit)
					require.Equal(t, payload, result.Data)
					return
				}
				require.Equal(t, vmData.AsynchronousCallBack, result.CallType)
				require.Equal(t, uint64(120), result.GasLimit)
				function, args, err := sc.argsParser.ParseCallData(string(result.Data))
				require.NoError(t, err)
				require.Equal(t, tc.function, function)
				asyncArgs, dataArgs, err := separateAsyncArguments(vmData.AsynchronousCallBack, args)
				require.NoError(t, err)
				require.Len(t, asyncArgs, 4)
				require.Len(t, dataArgs, len(tc.args)+2)
				require.Equal(t, tc.args, dataArgs[:len(tc.args)])
				require.Zero(t, new(big.Int).SetBytes(dataArgs[len(tc.args)]).Sign())
				require.Equal(t, []byte("receipt"), dataArgs[len(tc.args)+1])
			})
		}
	}
}

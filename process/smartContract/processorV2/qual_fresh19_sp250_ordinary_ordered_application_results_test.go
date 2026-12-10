package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Observe valid ordinary application output records only; no destination
// delivery, regulated holder, native authority or custody is constructed.
func TestQualFresh19SP250OrdinaryOrderedApplicationResults(t *testing.T) {
	for _, shard := range []byte{0, 1} {
		t.Run(map[byte]string{0: "local", 1: "remote"}[shard], func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			args.Marshalizer, args.Hasher = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			coordinator := mock.NewMultiShardsCoordinatorMock(2)
			coordinator.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
			args.ShardCoordinator = coordinator
			processor, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)

			sender := bytes.Repeat([]byte{0x42}, 32)
			sender[31] = 0
			executing := ordinaryShapeContract(t, 1, 0)
			recipient := ordinaryShapeContract(t, 2, shard)
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: executing, Value: big.NewInt(0), GasPrice: 3}
			hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
			require.NoError(t, err)
			outputAccount := &vmcommon.OutputAccount{
				Address: recipient, Nonce: 9,
				OutputTransfers: []vmcommon.OutputTransfer{
					{Index: 1, SenderAddress: executing, Value: big.NewInt(4), GasLimit: 11, CallType: vmData.DirectCall, Data: []byte("accept@61")},
					{Index: 2, SenderAddress: executing, Value: big.NewInt(7), GasLimit: 13, CallType: vmData.DirectCall, Data: []byte("accept@62")},
				},
			}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20,
				OutputAccounts: map[string]*vmcommon.OutputAccount{string(recipient): outputAccount}}
			callback, results := processor.createSmartContractResults(&vmcommon.VMInput{CallType: vmData.DirectCall},
				output, outputAccount, tx, hash)
			require.False(t, callback)
			require.Len(t, results, 2)
			expected := []struct {
				amount int64
				gas    uint64
				data   string
			}{{4, 11, "accept@61"}, {7, 13, "accept@62"}}
			sum := new(big.Int)
			for i, want := range expected {
				require.Equal(t, uint32(i+1), results[i].index)
				result := results[i].result.(*smartContractResult.SmartContractResult)
				reference := &smartContractResult.SmartContractResult{
					Nonce: 9 + uint64(i), Value: big.NewInt(want.amount),
					SndAddr: executing, RcvAddr: recipient, GasPrice: 3, GasLimit: want.gas,
					CallType: vmData.DirectCall, Data: []byte(want.data),
					PrevTxHash: hash, OriginalTxHash: hash, OriginalSender: sender,
				}
				wantBytes, err := args.Marshalizer.Marshal(reference)
				require.NoError(t, err)
				gotBytes, err := args.Marshalizer.Marshal(result)
				require.NoError(t, err)
				require.Equal(t, wantBytes, gotBytes)
				sum.Add(sum, result.Value)
			}
			require.Equal(t, big.NewInt(11), sum)
			require.Equal(t, big.NewInt(4), outputAccount.OutputTransfers[0].Value)
			require.Equal(t, big.NewInt(7), outputAccount.OutputTransfers[1].Value)
		})
	}
}

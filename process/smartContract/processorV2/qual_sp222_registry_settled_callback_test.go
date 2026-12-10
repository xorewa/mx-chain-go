package processorV2

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native callback transport for the two outputs asserted by the registry
// settlement state-machine tests. Gas and IDs are labelled synthetic inputs;
// neither a network proof nor an actual appointment is implied.
func TestQualSP222RegistryPendingAndSettledNativeCallback(t *testing.T) {
	const shard = uint32(1)
	const remaining = uint64(60000)
	token := []byte("TOKEN-abcdef")
	ordinal := binary.BigEndian.AppendUint64(nil, 0)
	system := bytes.Clone(core.SystemAccountAddress)
	system[len(system)-1] = uint8(shard)
	makeProcessor := func(id uint32) *scProcessor {
		args := createMockSmartContractProcessorArguments()
		coord, err := sharding.NewMultiShardCoordinator(3, id)
		require.NoError(t, err)
		args.ShardCoordinator = coord
		args.ArgsParser = smartContract.NewArgumentParser()
		processor, err := NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		return processor
	}
	destination, source := makeProcessor(shard), makeProcessor(core.MetachainShardId)
	original := &smartContractResult.SmartContractResult{SndAddr: bytes.Clone(core.ESDTSCAddress), RcvAddr: system, Value: big.NewInt(0), GasLimit: remaining + 700, GasPrice: 1, CallType: vmData.AsynchronousCall}
	async := &vmcommon.AsyncArguments{CallID: []byte{1}, CallerCallID: []byte{2}}
	for _, settled := range []bool{false, true} {
		output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining}
		if settled {
			output.ReturnData = [][]byte{token, ordinal}
		}
		result, err := destination.createAsyncCallBackSCRFromVMOutput(output, original, []byte{3}, async)
		require.NoError(t, err)
		require.Equal(t, vmData.AsynchronousCallBack, result.CallType)
		require.Equal(t, remaining, result.GasLimit)
		require.Equal(t, system, result.SndAddr)
		require.Equal(t, core.ESDTSCAddress, result.RcvAddr)
		retained := destination.deleteSCRsWithValueZeroGoingToMeta([]data.TransactionHandler{result})
		require.Equal(t, []data.TransactionHandler{result}, retained, "funded native callback must not be dropped")
		input, err := source.createVMCallInput(result, []byte{4}, false)
		require.NoError(t, err)
		ack, err := drwa.ParseRegistryAcknowledgment(input, 3)
		if !settled {
			require.ErrorIs(t, err, drwa.ErrInvalidRegistryAcknowledgment)
			require.Nil(t, ack)
		} else {
			require.NoError(t, err)
			require.Equal(t, &drwa.RegistryAcknowledgment{Shard: shard, TokenID: token, Ordinal: 0}, ack)
		}
	}
}

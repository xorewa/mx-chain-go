package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Observe the ordinary single-transfer callback input prepared from successful
// native VM output. This is input construction only, not callback execution.
func TestQualF4SP218OrdinaryCallbackInputReadback(t *testing.T) {
	caller, recipient := ordinaryShapeContract(t, 9, 0), ordinaryShapeContract(t, 10, 0)
	db := qualPartialsR01Accounts(t)
	destination, err := db.LoadAccount(recipient)
	require.NoError(t, err)
	account := destination.(state.UserAccountHandler)
	require.NoError(t, account.AddToBalance(big.NewInt(100)))
	require.NoError(t, db.SaveAccount(account))
	args := createMockSmartContractProcessorArguments()
	args.AccountsDB = db
	args.ArgsParser = smartContract.NewArgumentParser()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(a []byte) uint32 { return uint32(a[31]) }
	args.ShardCoordinator = shards
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	token := []byte("SAMPLE-abcdef")
	parsed, err := sc.getESDTParsedTransfers(caller, recipient, []byte(core.BuiltInFunctionESDTTransfer+"@53414d504c452d616263646566@07"))
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{
			CallerAddr: caller, OriginalCallerAddr: caller, OriginalTxHash: []byte("ordinary-origin"),
			CurrentTxHash: []byte("ordinary-current"), PrevTxHash: []byte("ordinary-previous"),
			CallType: vmData.AsynchronousCallBack, GasPrice: 4, GasProvided: 10000,
		},
		RecipientAddr: recipient,
	}
	output := &vmcommon.VMOutput{
		ReturnCode: vmcommon.Ok, GasRemaining: 3000,
		OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(recipient): {Address: recipient, OutputTransfers: []vmcommon.OutputTransfer{{
				Index: 1, Value: big.NewInt(0), GasLimit: 2000, Data: []byte("0@72656365697074"),
				CallType: vmData.AsynchronousCallBack, SenderAddress: caller,
			}}},
		},
	}
	// Callback input construction is a read-only ordinary operation.
	before, err := db.RootHash()
	require.NoError(t, err)
	before = bytes.Clone(before)
	journal := db.JournalLen()
	prepared, loaded, err := sc.prepareExecutionAfterBuiltInFunc(&inputDataAfterBuiltInCall{
		vmInput: input, vmOutput: output, parsedTransfer: parsed, callType: vmData.AsynchronousCallBack,
	})
	require.NoError(t, err)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, db.JournalLen())
	require.NotNil(t, loaded)
	require.Equal(t, recipient, loaded.AddressBytes())
	require.Equal(t, big.NewInt(100), loaded.GetBalance())
	require.Equal(t, recipient, prepared.RecipientAddr)
	require.Equal(t, caller, prepared.CallerAddr)
	require.Equal(t, caller, prepared.OriginalCallerAddr)
	require.Equal(t, input.OriginalTxHash, prepared.OriginalTxHash)
	require.Equal(t, input.CurrentTxHash, prepared.CurrentTxHash)
	require.Equal(t, input.PrevTxHash, prepared.PrevTxHash)
	require.Equal(t, vmData.AsynchronousCallBack, prepared.CallType)
	require.Equal(t, "callBack", prepared.Function)
	require.Equal(t, uint64(2000), prepared.GasProvided)
	require.Equal(t, uint64(4), prepared.GasPrice)
	require.Equal(t, big.NewInt(0), prepared.CallValue)
	// ParseArguments uses a raw first argument followed by hex arguments.
	require.Equal(t, [][]byte{[]byte("0"), []byte("receipt")}, prepared.Arguments)
	require.Len(t, prepared.ESDTTransfers, 1)
	require.Equal(t, token, prepared.ESDTTransfers[0].ESDTTokenName)
	require.Equal(t, big.NewInt(7), prepared.ESDTTransfers[0].ESDTValue)
	require.Zero(t, prepared.ESDTTransfers[0].ESDTTokenNonce)
	require.False(t, prepared.AllowInitFunction)
}

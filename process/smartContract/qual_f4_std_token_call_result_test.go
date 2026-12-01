package smartContract

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// A successful ordinary token transfer to a local contract carries the exact
// token amount, destination, call args and remaining gas to its follow-up call.
// Transfers without a local follow-up call must not create an execution input.
func TestQualF4StdOrdinaryTokenCallProjection(t *testing.T) {
	sender := make([]byte, 32)
	sender[0], sender[31] = 1, 1
	contract := make([]byte, 32)
	contract[8], contract[9], contract[31] = 5, 0, 1
	require.True(t, core.IsSmartContractAddress(contract))
	tokenID := []byte("SAMPLE-abcdef")
	coordinator := mock.NewMultiShardsCoordinatorMock(3)
	coordinator.CurrentShard = 1
	coordinator.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
	parser, err := parsers.NewESDTTransferParser(&marshallerMock.MarshalizerMock{})
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		shard    byte
		function bool
		output   bool
		enabled  bool
		code     vmcommon.ReturnCode
		follow   bool
	}{
		{"local-legacy", 1, true, true, false, vmcommon.Ok, true},
		{"local-current", 1, true, true, true, vmcommon.Ok, true},
		{"other-shard", 2, true, true, false, vmcommon.Ok, false},
		{"no-follow-up", 1, false, true, false, vmcommon.Ok, false},
		{"no-output", 1, true, false, false, vmcommon.Ok, false},
		{"vm-user-error", 1, true, true, false, vmcommon.UserError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destination := append([]byte(nil), contract...)
			destination[31] = tc.shard
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			if tc.enabled {
				flags.AddActiveFlags(common.IncrementSCRNonceInMultiTransferFlag)
			}
			processor := &scProcessor{
				shardCoordinator: coordinator, argsParser: NewArgumentParser(), esdtTransferParser: parser, enableEpochsHandler: flags,
			}
			arguments := [][]byte{tokenID, {7}}
			if tc.function {
				arguments = append(arguments, []byte("accept"), []byte("invoice"))
			}
			input := &vmcommon.ContractCallInput{
				VMInput: vmcommon.VMInput{
					CallerAddr: sender, Arguments: arguments, CallValue: big.NewInt(0),
					GasPrice: 11, GasProvided: 100, GasLocked: 3, OriginalTxHash: []byte("original"), CurrentTxHash: []byte("current"),
				},
				RecipientAddr: destination, Function: core.BuiltInFunctionESDTTransfer,
			}
			out := &vmcommon.VMOutput{ReturnCode: tc.code, OutputAccounts: make(map[string]*vmcommon.OutputAccount)}
			if tc.output {
				out.OutputAccounts[string(destination)] = &vmcommon.OutputAccount{
					Address:         destination,
					OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 51, Data: []byte("accept@696e766f696365")}},
				}
			}
			follow, call, err := processor.isSCExecutionAfterBuiltInFunc(&transaction.Transaction{SndAddr: sender, RcvAddr: destination}, input, out)
			require.NoError(t, err)
			require.Equal(t, tc.follow, follow)
			if !tc.follow {
				require.Nil(t, call)
				return
			}
			require.Equal(t, destination, call.RecipientAddr)
			require.Equal(t, sender, call.CallerAddr)
			require.Equal(t, "accept", call.Function)
			require.Equal(t, [][]byte{[]byte("invoice")}, call.Arguments)
			require.Equal(t, uint64(51), call.GasProvided)
			require.Equal(t, uint64(3), call.GasLocked)
			require.Equal(t, input.OriginalTxHash, call.OriginalTxHash)
			require.Equal(t, input.CurrentTxHash, call.CurrentTxHash)
			require.Zero(t, call.CallValue.Sign())
			require.Len(t, call.ESDTTransfers, 1)
			require.Equal(t, tokenID, call.ESDTTransfers[0].ESDTTokenName)
			require.Equal(t, big.NewInt(7), call.ESDTTransfers[0].ESDTValue)
			require.Zero(t, call.ESDTTransfers[0].ESDTTokenNonce)
		})
	}
}

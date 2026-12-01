package smartContract

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Owner 133.5: detached public-display checks for the versioned list.
// Built-in text is supplied by a stub; system text is supplied as VM output.
// No contract, admission, state changes, network or native host is exercised.
func TestQualF2CallerVisibleRefusalDisplayV3(t *testing.T) {
	var rows []struct {
		Surface   string `json:"surface"`
		Operation string `json:"operation"`
		Text      string `json:"text"`
	}
	raw, err := os.ReadFile("../../testscommon/testdata/drwa/lead50/public_native_refusal_texts_v3.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rows))
	require.Len(t, rows, 155)
	for _, row := range rows {
		t.Run(row.Surface+"/"+row.Operation+"/"+row.Text, func(t *testing.T) {
			arguments := createMockSmartContractProcessorArguments()
			arguments.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag, common.PenalizedTooMuchGasFlag, common.RepairCallbackFlag)
			sc, err := NewSmartContractProcessor(arguments)
			require.NoError(t, err)
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: row.Text}
			if row.Surface == "native-builtin" || row.Surface == "shard-carrier" || row.Surface == "metachain-carrier" {
				input := &vmcommon.ContractCallInput{}
				sc.blockChainHook = &testscommon.BlockChainHookStub{
					ProcessBuiltInFunctionCalled: func(got *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
						require.Same(t, input, got)
						return nil, errors.New(row.Text)
					},
				}
				output, err = sc.resolveBuiltInFunctions(input)
				require.NoError(t, err)
				require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: row.Text}, output)
			}
			text := []byte(output.ReturnMessage)

			account := &stateMock.UserAccountStub{}
			code := vmcommon.UserError.String()
			hash := []byte("display fixture")
			direct, _ := sc.createSCRsWhenError(account, hash, &transaction.Transaction{}, code, text, 0)
			require.Equal(t, text, direct.ReturnMessage)
			require.Equal(t, "@"+hex.EncodeToString([]byte(code)), string(direct.Data))
			async, fee := sc.createSCRsWhenError(account, hash, &smartContractResult.SmartContractResult{
				CallType: vmData.AsynchronousCall, GasPrice: 1, GasLimit: 100, Data: []byte("a@aa@bb@cc"),
			}, code, text, 20)
			require.Equal(t, vmData.AsynchronousCallBack, async.CallType)
			require.Equal(t, text, async.ReturnMessage)
			require.Equal(t, uint64(20), async.GasLimit)
			require.Equal(t, int64(80), fee.Int64())
			parts := strings.Split(string(async.Data), "@")
			require.Equal(t, []string{"", "04", hex.EncodeToString(text)}, parts)
			for _, result := range []*smartContractResult.SmartContractResult{direct, async} {
				entry := createNewLogFromSCRIfError(result)
				require.Equal(t, []byte(core.SignalErrorOperation), entry.Identifier)
				require.Equal(t, [][]byte{result.RcvAddr, text}, entry.Topics)
				require.Equal(t, [][]byte{result.Data}, entry.Data)
			}
		})
	}
}

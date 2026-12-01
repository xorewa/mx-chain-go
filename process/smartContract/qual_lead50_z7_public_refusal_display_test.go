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

// Owner 133.5: ordinary public display only. Supply reviewed text to a stub
// and render detached result/log objects. No contract, admission, state
// changes, network or native host is exercised.
func TestQualLead50Z7PublicRefusalDisplay(t *testing.T) {
	var rows []struct {
		Operation string `json:"operation"`
		Text      string `json:"text"`
	}
	raw, err := os.ReadFile("../../testscommon/testdata/drwa/lead50/public_native_refusal_texts.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rows))
	require.Len(t, rows, 33)
	// The native display example from LEAD50, not a reenactment of its run.
	rows = append(rows, struct {
		Operation string `json:"operation"`
		Text      string `json:"text"`
	}{"upstream_ordinary_text", "insufficient funds"})
	for _, row := range rows {
		t.Run(row.Operation, func(t *testing.T) {
			arguments := createMockSmartContractProcessorArguments()
			arguments.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag, common.PenalizedTooMuchGasFlag, common.RepairCallbackFlag)
			sc, err := NewSmartContractProcessor(arguments)
			require.NoError(t, err)
			input := &vmcommon.ContractCallInput{}
			sc.blockChainHook = &testscommon.BlockChainHookStub{
				ProcessBuiltInFunctionCalled: func(got *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
					require.Same(t, input, got)
					return nil, errors.New(row.Text)
				},
			}
			output, err := sc.resolveBuiltInFunctions(input)
			require.NoError(t, err)
			require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: row.Text}, output)
			text := []byte(output.ReturnMessage)
			if row.Operation == "ESDTTransfer" {
				require.Len(t, text, 66)
			}
			if row.Operation == "upstream_ordinary_text" {
				require.Len(t, text, 18)
			}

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

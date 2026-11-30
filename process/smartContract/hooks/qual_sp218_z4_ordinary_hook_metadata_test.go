package hooks

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryHookInterfaces(t *testing.T) {
	accounts := &stateMock.AccountsStub{}
	fs := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, fs.Add("sample", &mock.BuiltInFunctionStub{}))
	h := &BlockChainHookImpl{accounts: accounts, builtInFunctions: fs}
	require.Same(t, accounts, h.GetAccountsAdapter())
	require.True(t, h.IsBuiltinFunctionName("sample"))
	m, err := h.GetAllState([]byte("sample"))
	require.NoError(t, err)
	require.Nil(t, m)
	require.NoError(t, h.SetVMContainer(&mock.VMContainerMock{GetCalled: func(key []byte) (vmcommon.VMExecutionHandler, error) {
		require.Equal(t, []byte{0x05, 0x00}, key)
		return &mock.VMExecutionHandlerStub{RunSmartContractCallCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		}}, nil
	}}))
	addr := make([]byte, 32)
	addr[8] = 0x05
	out, err := h.ExecuteSmartContractCallOnOtherVM(&vmcommon.ContractCallInput{RecipientAddr: addr})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
}

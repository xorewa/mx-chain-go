package processProxy

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type z4TestAdapter struct{ *testscommon.SCProcessorMock }

func (*z4TestAdapter) GetCompositeTestError() error          { return nil }
func (*z4TestAdapter) GetGasRemaining() uint64               { return 0 }
func (*z4TestAdapter) GetAllSCRs() []data.TransactionHandler { return nil }
func (*z4TestAdapter) CleanGasRefunded()                     {}
func TestQualSP218Z4OrdinaryTestProxyDelegation(t *testing.T) {
	tx := &transaction.Transaction{Nonce: 3}
	record := &smartContractResult.SmartContractResult{Nonce: 4}
	calls := 0
	mock := &testscommon.SCProcessorMock{ExecuteSmartContractTransactionCalled: func(g data.TransactionHandler, _, _ state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		calls++
		require.Same(t, tx, g)
		return vmcommon.Ok, nil
	}, ExecuteBuiltInFunctionCalled: func(g data.TransactionHandler, _, _ state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		calls++
		require.Same(t, tx, g)
		return vmcommon.Ok, nil
	}, DeploySmartContractCalled: func(g data.TransactionHandler, _ state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		calls++
		require.Same(t, tx, g)
		return vmcommon.Ok, nil
	}, ProcessIfErrorCalled: func(_ state.UserAccountHandler, _ []byte, g data.TransactionHandler, _ string, _ []byte, _ int, _ uint64) error {
		calls++
		require.Same(t, tx, g)
		return nil
	}, IsPayableCalled: func(a, b []byte) (bool, error) {
		calls++
		require.Equal(t, []byte("sender"), a)
		require.Equal(t, []byte("receiver"), b)
		return true, nil
	}, ProcessSmartContractResultCalled: func(g *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
		calls++
		require.Same(t, record, g)
		return vmcommon.Ok, nil
	}, CheckBuiltinFunctionIsExecutableCalled: func(n string, g data.TransactionHandler) error {
		calls++
		require.Equal(t, "sample", n)
		require.Same(t, tx, g)
		return nil
	}}
	p := &scProcessorTestProxy{testScProcessor: &z4TestAdapter{mock}}
	for _, fn := range []func() (vmcommon.ReturnCode, error){func() (vmcommon.ReturnCode, error) { return p.ExecuteSmartContractTransaction(tx, nil, nil) }, func() (vmcommon.ReturnCode, error) { return p.ExecuteBuiltInFunction(tx, nil, nil) }, func() (vmcommon.ReturnCode, error) { return p.DeploySmartContract(tx, nil) }, func() (vmcommon.ReturnCode, error) { return p.ProcessSmartContractResult(record) }} {
		rc, err := fn()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, rc)
	}
	require.NoError(t, p.ProcessIfError(nil, nil, tx, "sample", nil, 0, 0))
	ok, err := p.IsPayable([]byte("sender"), []byte("receiver"))
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, p.CheckBuiltinFunctionIsExecutable("sample", tx))
	require.Equal(t, 7, calls)
}

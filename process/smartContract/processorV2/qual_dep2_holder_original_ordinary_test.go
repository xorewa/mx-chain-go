package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The ordinary processor has no installed native holder writer. A normal
// transaction remains unselected; the missing optional component must not
// read or change account state.
func TestDep2HolderOriginalAbsentOnOrdinaryProcessor(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	accesses := 0
	args.AccountsDB = &stateMock.AccountsStub{
		GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			accesses++
			return nil, nil
		},
		LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			accesses++
			return nil, nil
		},
		SaveAccountCalled: func(vmcommon.AccountHandler) error {
			accesses++
			return nil
		},
	}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{
		SndAddr: []byte("ordinary sender"), RcvAddr: []byte("ordinary receiver"),
		Value: big.NewInt(7), Nonce: 4, GasLimit: 50000, GasPrice: 1,
	}
	require.False(t, sc.SelectDRWAHolderDecisionOriginal(tx))
	code, err := sc.ExecuteDRWAHolderDecisionOriginal(tx, nil, nil, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Zero(t, accesses)
	require.Equal(t, big.NewInt(7), tx.Value)
	require.Equal(t, uint64(4), tx.Nonce)
}

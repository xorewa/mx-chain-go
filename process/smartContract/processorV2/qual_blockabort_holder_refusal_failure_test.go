package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// BLOCKABORT H: a refused decision original ends in the native failure
// processing (the ordinary outcome is pinned through the real processors in
// qual_dep2_round31_holder_gas_penalty_test.go and the factory-node test).
// Only a failure of that native processing itself - here the post-payment
// snapshot cannot be restored - is returned as a node fault.
func TestQualBlockAbortHolderRefusalFailureProcessingFault(t *testing.T) {
	fault := errors.New("TEST ONLY revert unavailable")
	forwarded := 0
	sc := &scProcessor{vmOutputCacher: cache.NewCacherMock(),
		accounts: &stateMock.AccountsStub{RevertToSnapshotCalled: func(int) error { return fault }},
		badTxForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
			forwarded++
			return nil
		}}}
	failure := NewFailureContext()
	code, err := sc.refuseNativeHolderDecisionOriginal(&transaction.Transaction{Value: big.NewInt(0)}, []byte("hash"),
		&stateMock.UserAccountStub{}, failure)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Same(t, fault, err)
	require.Equal(t, 1, forwarded, "the failed transaction was forwarded before the native processing failed")
	require.True(t, failure.processFail)
	require.Equal(t, "DRWA native operation refused", failure.errorMessage)
}

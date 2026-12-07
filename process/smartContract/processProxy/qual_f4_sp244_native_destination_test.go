package processProxy

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type qualF4DestinationRefusal struct {
	*testscommon.SCProcessorMock
	seen        *transaction.Transaction
	destination state.UserAccountHandler
	hash        []byte
	cause       error
}

func (r *qualF4DestinationRefusal) ExecuteDRWANativeDestinationOriginal(tx *transaction.Transaction, destination state.UserAccountHandler, hash []byte) (vmcommon.ReturnCode, error) {
	r.seen, r.destination, r.hash = tx, destination, hash
	return vmcommon.ExecutionFailed, r.cause
}

// The selected processor is the only destination evidence owner. Neither an
// absent owner nor its own refusal may execute a separate public operation.
func TestQualF4SP244DestinationProxyKeepsOwnerRefusal(t *testing.T) {
	calls := 0
	ordinary := &testscommon.SCProcessorMock{ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		calls++
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}}
	proxy := &scProcessorProxy{processor: ordinary}
	original := &transaction.Transaction{}
	destination := &stateMock.UserAccountStub{}
	hash := make([]byte, 32)
	code, err := proxy.ExecuteDRWANativeDestinationOriginal(original, destination, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	refusal := errors.New("destination source evidence unavailable")
	selected := &qualF4DestinationRefusal{SCProcessorMock: ordinary, cause: refusal}
	proxy.processor = selected
	code, err = proxy.ExecuteDRWANativeDestinationOriginal(original, destination, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, refusal)
	require.Same(t, original, selected.seen)
	require.Same(t, destination, selected.destination)
	require.Equal(t, hash, selected.hash)
	require.Zero(t, calls)
}

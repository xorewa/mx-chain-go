package processProxy

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The proxy delegates only. This test dependency refuses every execution
// and selects no original; it neither admits the held value operations nor
// supplies authentication, holder decision or destination evidence.
type r24RefusingNativeOwner struct {
	*testscommon.SCProcessorMock
	t        *testing.T
	original *transaction.Transaction
	src, dst state.UserAccountHandler
	hash     []byte
	gas      uint64
	cause    error
	calls    map[string]int
}

func (r *r24RefusingNativeOwner) SelectDRWADirectHolderOriginal(tx *transaction.Transaction) bool {
	require.Same(r.t, r.original, tx)
	r.calls["value-select"]++
	return false
}
func (r *r24RefusingNativeOwner) SelectDRWAHolderDecisionOriginal(tx *transaction.Transaction) bool {
	require.Same(r.t, r.original, tx)
	r.calls["decision-select"]++
	return false
}
func (r *r24RefusingNativeOwner) ExecuteDRWADirectHolderOriginal(tx *transaction.Transaction, src, dst state.UserAccountHandler, auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	return r.refuse("value", tx, src, dst, auth)
}
func (r *r24RefusingNativeOwner) ExecuteDRWAHolderDecisionOriginal(tx *transaction.Transaction, src, dst state.UserAccountHandler, auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	return r.refuse("decision", tx, src, dst, auth)
}
func (r *r24RefusingNativeOwner) refuse(name string, tx *transaction.Transaction, src, dst state.UserAccountHandler, auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	require.Same(r.t, r.original, tx)
	require.Same(r.t, r.src, src)
	require.Same(r.t, r.dst, dst)
	require.Nil(r.t, auth)
	r.calls[name]++
	return vmcommon.ExecutionFailed, r.cause
}
func (r *r24RefusingNativeOwner) ExecuteDRWANativeDestinationOriginalWithReservation(tx *transaction.Transaction, dst state.UserAccountHandler, hash []byte, gas uint64) (vmcommon.ReturnCode, error) {
	require.Same(r.t, r.original, tx)
	require.Same(r.t, r.dst, dst)
	require.Equal(r.t, r.hash, hash)
	require.Equal(r.t, r.gas, gas)
	r.calls["reserved"]++
	return vmcommon.ExecutionFailed, r.cause
}

func TestQualR24ResidualNativeProxyNoFallback(t *testing.T) {
	ordinary := &testscommon.SCProcessorMock{ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
		t.Fatal("the proxy must not dispatch to a different execution owner")
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}}
	owner := &r24RefusingNativeOwner{SCProcessorMock: ordinary, t: t, original: &transaction.Transaction{},
		src: &stateMock.UserAccountStub{}, dst: &stateMock.UserAccountStub{}, hash: make([]byte, 32), gas: 7,
		cause: errors.New("selected native owner unavailable"), calls: map[string]int{}}
	proxy := &scProcessorProxy{processor: ordinary}
	for _, selected := range []bool{false, true} {
		want := vm.ErrDRWAExecution
		if selected {
			proxy.processor = owner
			want = owner.cause
		}
		require.False(t, proxy.SelectDRWADirectHolderOriginal(owner.original))
		require.False(t, proxy.SelectDRWAHolderDecisionOriginal(owner.original))
		code, err := proxy.ExecuteDRWADirectHolderOriginal(owner.original, owner.src, owner.dst, nil)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, want)
		code, err = proxy.ExecuteDRWAHolderDecisionOriginal(owner.original, owner.src, owner.dst, nil)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, want)
		code, err = proxy.ExecuteDRWANativeDestinationOriginalWithReservation(owner.original, owner.dst, owner.hash, owner.gas)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, want)
	}
	require.Equal(t, map[string]int{"value-select": 1, "decision-select": 1, "value": 1, "decision": 1, "reserved": 1}, owner.calls)
}

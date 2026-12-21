package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Error classes step 2, rule P (r1 §1.2): the INITIAL plane's authenticated
// state reads classify their error with vm.DRWAStoreFault. A content refusal
// keeps its class, an already marked fault is kept as is, positive store
// evidence (a missing trie node, a closing store) is node-local, and any
// other failure is no longer node-local by default: it stays deterministic
// (the retired nativeInitialStateRead made it node-local).
func TestQualClaudeN2PlaneCauseStateReadClassifier(t *testing.T) {
	require.NoError(t, vm.DRWAStoreFault(nil))
	for _, content := range []error{ErrFinalityImport, ErrInitialHistoryIncomplete, ErrHolderDecisionAdmission, errInvalidGenesisState} {
		require.Equal(t, content, vm.DRWAStoreFault(content))
	}
	local := vm.DRWALocalRecordFault("labelled synthetic record")
	require.Same(t, local, vm.DRWAStoreFault(local))
	for name, storage := range map[string]error{
		"missing trie node": core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("not found"), "labelled synthetic store"),
		"closing store":     fmt.Errorf("read: %w", core.ErrDBIsClosed),
	} {
		got := vm.DRWAStoreFault(storage)
		require.ErrorIs(t, got, vm.ErrDRWAExecution, name)
		require.ErrorIs(t, got, storage, name)
	}
	other := errors.New("labelled synthetic decode failure of committed bytes")
	require.Same(t, other, vm.DRWAStoreFault(other))
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(vm.DRWAStoreFault(other)))
}

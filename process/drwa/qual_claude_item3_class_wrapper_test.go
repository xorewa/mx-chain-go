package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// ERROR_CLASS_RULES r2 §1.5: process/drwa's class helpers are thin wrappers
// of the one vm classifier. A store miss carried inside a public error is
// still this node's storage (rule P): node-local, never a public refusal.
func TestQualClaudeItem3NodeLocalFaultIsTheVMClassifier(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing"), "labelled synthetic store")
	content := errors.New("labelled synthetic content refusal")
	for name, err := range map[string]error{
		"nil": nil, "content": content, "marker": vm.ErrDRWAExecution, "store miss": missing,
		"public store miss": vm.NewDRWAPublicError("refused", missing), "pending": nativeWorkPending(content),
		"validator set": vm.ErrDRWAValidatorSetUnavailable, "public content": vm.NewDRWAPublicError("refused", content),
	} {
		require.Equal(t, vm.ClassOfDRWAError(err) == vm.DRWANodeLocal, nodeLocalFault(err), name)
	}
	require.True(t, nodeLocalFault(vm.NewDRWAPublicError("refused", missing)))
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(nativeWorkPending(content)))
	require.ErrorIs(t, keepNodeLocalFault(vm.NewDRWAPublicError("refused", missing), ErrHolderDecisionAdmission), vm.ErrDRWAExecution)
}

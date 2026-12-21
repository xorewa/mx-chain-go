package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// N-1 (final review, 18 Dec). Every sentinel nativeDirectHolderRefusal admits
// as a content refusal, combined with every node-local cause, must stop this
// node (vm.ErrDRWAExecution) and never become the public refusal. A bare
// sentinel stays the public refusal.
var claudeS1RefusalSentinels = []error{errDirectHolderRoute, errOrderedBatch, errLifecycleClosed, errCurrentLifecycle,
	errCurrentLocalDependency, errSetupLocalState, errSupplyAccounting, ErrHolderDecisionAdmission, ErrCarrierUnderfunded,
	state.ErrAccNotFound}

func claudeS1NodeLocalCauses() map[string]error {
	return map[string]error{
		"DRWA execution fault":      vm.ErrDRWAExecution,
		"validator set unavailable": vm.ErrDRWAValidatorSetUnavailable,
		"trie node missing":         core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing trie node"), "labelled synthetic store"),
		"wrapped trie node missing": fmt.Errorf("read: %w", core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("missing trie node"), "x")),
	}
}

func TestQualClaudeS1NodeLocalCauseNeverBecomesAPublicRefusal(t *testing.T) {
	for _, sentinel := range claudeS1RefusalSentinels {
		require.True(t, nativeDirectHolderRefusal(sentinel), "%v is an admitted refusal sentinel", sentinel)
		// Control: the bare sentinel is the public refusal; content and nil
		// causes keep the sentinel at a replacing site.
		out := holderDecisionOutcome(sentinel)
		require.ErrorIs(t, out, vm.ErrDRWADirectHolderRefused, "%v", sentinel)
		require.False(t, errors.Is(out, vm.ErrDRWAExecution))
		content := fmt.Errorf("%w: synthetic content", ErrHolderDecisionAdmission)
		require.True(t, keepNodeLocalFault(nil, sentinel) == sentinel)
		require.True(t, keepNodeLocalFault(content, sentinel) == sentinel)
		require.True(t, keepNodeLocalFault(errors.New("labelled content decode error"), sentinel) == sentinel)
		for name, cause := range claudeS1NodeLocalCauses() {
			for label, combined := range map[string]error{
				"joined":  errors.Join(sentinel, cause),
				"wrapped": fmt.Errorf("%w: %w", sentinel, cause),
			} {
				out := holderDecisionOutcome(combined)
				require.ErrorIs(t, out, vm.ErrDRWAExecution, "%v %s %s", sentinel, label, name)
				require.False(t, errors.Is(out, vm.ErrDRWADirectHolderRefused), "%v %s %s became a public refusal", sentinel, label, name)
			}
			replaced := keepNodeLocalFault(cause, sentinel)
			require.ErrorIs(t, replaced, vm.ErrDRWAExecution, "%v replacing %s", sentinel, name)
			require.ErrorIs(t, replaced, cause, "the cause is kept")
		}
	}
	// ErrFinalityImport alone is not read as availability: it also names
	// deterministic results (no executing block, an absent installed
	// owner). The holder's retained-history read is classified at its
	// source instead (holderCurrentLineage.go).
	require.True(t, keepNodeLocalFault(ErrFinalityImport, ErrHolderDecisionAdmission) == ErrHolderDecisionAdmission)
}

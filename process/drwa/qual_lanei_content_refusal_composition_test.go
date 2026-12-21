package drwa

import (
	"errors"
	"fmt"
	"testing"

	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// Round 56 reconcile, class 6, step 2: the freeze's outcome rule (the
// ExecuteOriginal defer and holderDecisionOutcome: node-local first) with
// Round 56's content list (nativeDirectHolderContentRefusal). A content
// refusal alone is the public refusal on every node; the same refusal
// carrying a node-local cause stops this node; carrying pending work it
// stays pending (error class rules r1 §1.1).

var laneIContentRefusals = []error{errForwardEligibilityFactor, errForwardComplianceFactor, ErrEmergencyHead,
	errCertificate, errInvalidAuthoritySignatures, nativeBuiltins.ErrNotEnoughGas, nativeBuiltins.ErrInsufficientFunds,
	nativeBuiltins.ErrESDTIsFrozenForAccount, nativeBuiltins.ErrESDTTokenIsPaused, nativeBuiltins.ErrActionNotAllowed,
	nativeBuiltins.ErrInvalidArguments, nativeBuiltins.ErrNegativeValue}

func TestQualLaneIContentRefusalCompositionInHolderDecisionOutcome(t *testing.T) {
	for _, sentinel := range laneIContentRefusals {
		content := fmt.Errorf("TEST ONLY content: %w", sentinel)
		got := holderDecisionOutcome(content)
		require.ErrorIs(t, got, vm.ErrDRWADirectHolderRefused, sentinel.Error())
		require.ErrorIs(t, got, sentinel)
		require.False(t, errors.Is(got, vm.ErrDRWAExecution), sentinel.Error())
		for name, cause := range claudeS1NodeLocalCauses() {
			got = holderDecisionOutcome(errors.Join(content, cause))
			require.ErrorIs(t, got, vm.ErrDRWAExecution, sentinel.Error()+" with "+name)
			require.False(t, errors.Is(got, vm.ErrDRWADirectHolderRefused), sentinel.Error()+" with "+name)
			require.ErrorIs(t, got, cause)
		}
		got = holderDecisionOutcome(errors.Join(content, vm.ErrDRWANativeWorkPending))
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got), sentinel.Error())
		require.False(t, errors.Is(got, vm.ErrDRWADirectHolderRefused))
	}
}

// Through the real ExecuteOriginal on the authenticated first-supply
// original: each content refusal is the public refusal, and the same
// refusal joined or wrapped with each node-local cause stops this node.
func TestQualLaneIContentRefusalCompositionThroughExecuteOriginal(t *testing.T) {
	for _, sentinel := range laneIContentRefusals {
		t.Run(sentinel.Error()+"/content", func(t *testing.T) {
			s := newClaudeDirectFTSupply(t)
			s.ingress.resErr = fmt.Errorf("TEST ONLY content: %w", sentinel)
			_, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
			require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused)
			require.ErrorIs(t, err, sentinel)
			require.False(t, errors.Is(err, vm.ErrDRWAExecution))
		})
		for name, cause := range claudeS1NodeLocalCauses() {
			for label, combine := range map[string]func(error, error) error{
				"joined":  func(a, b error) error { return errors.Join(a, b) },
				"wrapped": func(a, b error) error { return fmt.Errorf("%w: %w", a, b) },
			} {
				t.Run(sentinel.Error()+"/"+name+"/"+label, func(t *testing.T) {
					s := newClaudeDirectFTSupply(t)
					s.ingress.resErr = combine(sentinel, cause)
					_, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
					require.ErrorIs(t, err, vm.ErrDRWAExecution, "a node-local cause stops this node")
					require.False(t, errors.Is(err, vm.ErrDRWADirectHolderRefused), "never the public refusal")
					require.ErrorIs(t, err, cause)
				})
			}
		}
		t.Run(sentinel.Error()+"/pending", func(t *testing.T) {
			s := newClaudeDirectFTSupply(t)
			s.ingress.resErr = errors.Join(sentinel, vm.ErrDRWANativeWorkPending)
			_, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
			require.False(t, errors.Is(err, vm.ErrDRWADirectHolderRefused))
		})
	}
}

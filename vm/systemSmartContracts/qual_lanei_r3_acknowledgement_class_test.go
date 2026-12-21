package systemSmartContracts

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// REVIEW_RECHECK R-3: a refused registry acknowledgement fell through to the
// ESDT contract's own answer whatever its class, so a node whose owner read
// failed on its own storage answered the callback as a node without DRWA
// while a node that served the read recorded the acknowledgement: the
// callback's committed outcome differed between nodes. Now only a
// deterministic refusal falls through; a node-local cause fails the block
// and is latched (the node stops); pending work fails the block and is
// never latched.
func TestQualLaneIRegistryAcknowledgementFailureByClass(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
	for _, tc := range []struct {
		name    string
		err     error
		code    vmcommon.ReturnCode
		latched bool
	}{
		{"deterministic refusal", errors.New("TEST ONLY not the acknowledgement of a member this node holds"), vmcommon.FunctionNotFound, false},
		{"DRWA execution fault", fmt.Errorf("TEST ONLY: %w", vm.ErrDRWAExecution), vmcommon.ExecutionFailed, true},
		{"validator set unavailable", vm.ErrDRWAValidatorSetUnavailable, vmcommon.ExecutionFailed, true},
		{"missing trie node", missing, vmcommon.ExecutionFailed, true},
		{"pending native work", vm.DRWAWorkPending(errors.New("TEST ONLY cursor")), vmcommon.ExecutionFailed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &qualSP238Acknowledger{publicClassifier: &publicClassifier{}, completion: 300, err: tc.err}
			e, context := qualSP234Contract(t, owner, core.FungibleESDT)
			callback := qualSP238Input(vmData.AsynchronousCallBack, "callBack", core.ESDTSCAddress)
			context.SetGasProvided(1000)
			require.Equal(t, tc.code, e.Execute(callback))
			require.Len(t, owner.seen, 1)
			require.EqualValues(t, 1000, context.GasLeft(), "nothing is charged")
			require.Equal(t, tc.latched, context.drwaExecutionError.Load() != nil, "latch")

			completion, taken, failure := context.acknowledgeDRWARegistryDelta(callback)
			require.False(t, taken)
			require.EqualValues(t, 300, completion)
			if tc.code == vmcommon.FunctionNotFound {
				require.NoError(t, failure, "a deterministic refusal is the contract's own answer")
			} else {
				require.Same(t, tc.err, failure)
			}
		})
	}
}

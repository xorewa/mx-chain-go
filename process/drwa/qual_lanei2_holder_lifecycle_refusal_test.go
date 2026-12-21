package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type laneI2Requalify struct{ err error }

func (r *laneI2Requalify) VerifyCurrentizedTarget([]byte, uint64, []byte) error { return r.err }
func (r *laneI2Requalify) IsInterfaceNil() bool                                 { return r == nil }

type laneI2Closure struct{ err error }

func (c *laneI2Closure) VerifyClosurePlanNeed(HolderDecisionView, []byte) error { return c.err }
func (c *laneI2Closure) IsInterfaceNil() bool                                   { return c == nil }

// Lane I2 (holder decision cause enumeration, holder_causes.tsv): the
// lifecycle matrix of a positive holder decision runs before the authority
// check, so any wallet reaches it. Its readers answer from committed state:
// Active+SETUP without this shard's readiness item (ErrSetupShard,
// setupShard.go VerifySetupReadiness), Active+REQUALIFYING before the target
// is currentized (errRequalification). Each was returned raw, which
// holderDecisionOutcome passes through and processorV2 joins with
// vm.ErrDRWAExecution: the block failed on every node. Each is now the
// decision's ordinary refusal with its cause kept; a node-local or pending
// cause keeps its class.
func TestQualLaneI2HolderLifecycleAnswerIsDecidedAtSource(t *testing.T) {
	a := &HolderDecisionAdmission{args: ArgsHolderDecisionAdmission{Setup: &SetupShard{}}}
	token := []byte("TOKEN-abcdef")
	setup := HolderDecisionView{Activation: "Active", Lifecycle: "SETUP", Token: token, CEBEpoch: 0}
	requalifying := HolderDecisionView{Activation: "Active", Lifecycle: "REQUALIFYING", Token: token, CEBEpoch: 1}
	windDown := HolderDecisionView{Activation: "WindDownDeny", Lifecycle: "WIND_DOWN", Token: token, CEBEpoch: 1}

	deterministic := map[string]struct {
		view  HolderDecisionView
		in    holderDecisionInputs
		cause error
	}{
		"setup readiness":   {setup, holderDecisionInputs{}, ErrSetupShard},
		"requalification":   {requalifying, holderDecisionInputs{requalify: &laneI2Requalify{err: errRequalification}}, errRequalification},
		"closure need":      {windDown, holderDecisionInputs{closure: &laneI2Closure{err: errRequalification}}, errRequalification},
		"unlisted sentinel": {requalifying, holderDecisionInputs{requalify: &laneI2Requalify{err: ErrFinalityImport}}, ErrFinalityImport},
	}
	for name, c := range deterministic {
		got := a.lifecycle(c.in, c.view, nil)
		require.ErrorIs(t, got, ErrHolderDecisionAdmission, name)
		require.ErrorIs(t, got, c.cause, "%s: the cause is kept", name)
		require.False(t, errors.Is(got, vm.ErrDRWAExecution), name)
		out := holderDecisionOutcome(got)
		require.ErrorIs(t, out, vm.ErrDRWADirectHolderRefused, "%s: the public refusal", name)
		require.False(t, errors.Is(out, vm.ErrDRWAExecution), name)
	}
	for name, local := range claudeS1NodeLocalCauses() {
		got := a.lifecycle(holderDecisionInputs{requalify: &laneI2Requalify{err: errors.Join(errRequalification, local)}}, requalifying, nil)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got), name)
		require.False(t, errors.Is(holderDecisionOutcome(got), vm.ErrDRWADirectHolderRefused), name)
	}
	got := a.lifecycle(holderDecisionInputs{requalify: &laneI2Requalify{err: vm.DRWAWorkPending(errRequalification)}}, requalifying, nil)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
	require.NoError(t, a.lifecycle(holderDecisionInputs{requalify: &laneI2Requalify{}}, requalifying, nil))
	require.NoError(t, a.lifecycle(holderDecisionInputs{}, HolderDecisionView{Activation: "Active", Lifecycle: "OPEN"}, nil))
}

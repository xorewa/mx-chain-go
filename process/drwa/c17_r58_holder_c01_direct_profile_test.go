package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 R58: the selected C01 direct-transfer profile is the OPEN row of an
// Active token only. With both holder decisions FINAL, the same plane whose
// activation record has left Active (wind-down deny) is refused by the C01
// profile projection as the deterministic route refusal, with no state change.
func TestC17R58C01DirectProfileRequiresAnActivePlane(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	token := views[HolderEligibilityDecision].Token
	p := c.a.NativeHolderPolicy()
	require.NotNil(t, p)
	binding := positionTransferBinding{token: bytes.Clone(token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
	require.NoError(t, p.verifyCurrentC01DirectProfile(ctx, binding), "control: the Active plane is the C01 direct row")

	// The activation record leaves Active in a committed block; the next
	// block's plane binds that committed record.
	c.w.activation("WindDownDeny")
	_, activeRaw, _, err := c.n.imp.executingBlock()
	require.NoError(t, err)
	active := &block.HeaderV3{}
	require.NoError(t, active.Unmarshal(activeRaw))
	c.clock.End(ctx)
	c.n.commit(active)
	ctx = c.open(c.n.next(false))
	defer c.clock.End(ctx)
	root, journal := qualSP224State(t, c.n.store)
	in := c.a.inputs()
	current, dependency, err := c.a.args.Dependencies.verifiedCurrentEpoch(token, 1)
	require.NoError(t, err)
	plane, err := c.a.verifyNativeHolderPlane(in, ctx, token, 1, current.hash, dependency, current)
	require.NoError(t, err, "precondition: the plane itself still reads")
	require.Equal(t, "WindDownDeny", plane.ActivationState)

	err = p.verifyCurrentC01DirectProfile(ctx, binding)
	require.Same(t, errDirectHolderRoute, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	after, j := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

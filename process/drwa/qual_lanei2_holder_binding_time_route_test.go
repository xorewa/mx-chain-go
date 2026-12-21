package drwa

import (
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane I2 (SP2-24 inventory, coordinator ruling 3): the R1 revision-3
// binding takes the origin's nonce and header milliseconds from the
// evaluated HeaderTimeContext of the executing block, the typed route of the
// executing-block consumers. Both routes give the same value for the same
// header: the context's own coordinates and the native helper the
// historical readers use over the executing header.
func TestQualLaneI2HolderBindingOriginTimeIsTheEvaluatedContext(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	req, view, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
	defer o.clock.End(ctx)
	o.consumer.finish = func(_ *vmcommon.VMOutput, complete func() error) error { return complete() }
	rc, err := o.process(o.transaction(req, 0))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, rc)
	key, err := o.codec.holderBindingKey(o.a.codec.hasher.Compute(string(o.pending(view.Key))))
	require.NoError(t, err)
	raw, err := o.n.imp.records.read(key)
	require.NoError(t, err)
	b, err := o.codec.decodeHolderBinding(raw)
	require.NoError(t, err)

	context, err := o.a.inputs().source.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	identity, shard := context.HeaderIdentity()
	require.Equal(t, b.origin, identity)
	require.Equal(t, o.n.imp.args.SelfShardID, shard)
	leased, err := context.Milliseconds()
	require.NoError(t, err)
	_, _, nonce, _, err := context.ExecutionCoordinates()
	require.NoError(t, err)
	native, err := headertime.NativeHeaderMilliseconds(o.n.imp.header, o.n.imp.args.HolderPriorFlags)
	require.NoError(t, err)
	require.NotZero(t, leased)
	require.Equal(t, uint64(leased), b.originHeaderTimeMs, "the evaluated context's lease")
	require.Equal(t, uint64(native), b.originHeaderTimeMs, "the same value as the native helper over the same header")
	require.Equal(t, nonce, b.originNonce)
	require.Equal(t, o.n.imp.header.GetNonce(), b.originNonce)
}

// The route itself, as source: the binding writer reads the evaluated
// context and never the native helper over a captured header.
func TestQualLaneI2HolderBindingTimeRouteIsPinned(t *testing.T) {
	raw, err := os.ReadFile("holderNativeSuccessBinding.go")
	require.NoError(t, err)
	src := string(raw)
	start := strings.Index(src, "func writeHolderSuccessBinding(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(src[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := src[start : start+1+end]
	require.Contains(t, body, "source.EvaluatedHeaderTimeContext()")
	require.Contains(t, body, "context.Milliseconds()")
	require.Contains(t, body, "context.ExecutionCoordinates()")
	require.NotContains(t, src, "NativeHeaderMilliseconds")
	require.NotContains(t, body, "f.header")
}

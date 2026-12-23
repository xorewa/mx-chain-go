package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// This recorder exercises only the typed S04 handoff and native recheck.
// Its nil return is a synthetic interface control, not a replica/ACK fact.
type qualR24S03ReplicaProbe struct {
	t          *testing.T
	context    *HeaderTimeContext
	request    d01CurrentizationRequest
	transition d01CanonicalOriginalTransition
	calls      int
	during     func()
}

func (p *qualR24S03ReplicaProbe) IsInterfaceNil() bool { return p == nil }

func (p *qualR24S03ReplicaProbe) VerifyD01CanonicalReplica(context *HeaderTimeContext,
	request d01CurrentizationRequest, transition d01CanonicalOriginalTransition) error {
	p.calls++
	require.Same(p.t, p.context, context)
	require.Equal(p.t, p.request, request)
	require.Equal(p.t, p.transition, transition)
	if p.during != nil {
		p.during()
	}
	return nil
}

func TestQualR24S03OriginalReplicaRecheckSYNTHETIC(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}
	s.finality.args.Source = native
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	root, journal := qualSP224State(t, w.store)
	unchanged := func() {
		t.Helper()
		got, j := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, j)
	}
	// The complete local original transition must already resolve.
	actual, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.NoError(t, err)
	require.Equal(t, history.want, actual)
	unchanged()
	// Remove only availability of S. The actual selected H and M
	// remain held, and B still names the original route.
	original := source.headers[string(history.want.Origin)]
	require.NotNil(t, original)
	delete(source.headers, string(history.want.Origin))
	actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.ErrorIs(t, err, errD01Enrollment)
	require.Empty(t, actual)
	unchanged()
	source.headers[string(history.want.Origin)] = original
	actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.NoError(t, err)
	require.Equal(t, history.want, actual)
	unchanged()

	probe := &qualR24S03ReplicaProbe{t: t, context: w.ctx, request: request, transition: history.want}
	s.replicas = probe
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	require.Equal(t, 1, probe.calls)
	unchanged()
	// The exact same fixture and interface answer refuse if the real
	// evaluated-header lifetime ends during the callback.
	probe.during = func() { w.clock.End(w.ctx) }
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	require.Equal(t, 2, probe.calls, "the final native recheck must run after the interface")
	unchanged()
}

func TestQualR24S03OriginalHistoricalItemUnavailableSYNTHETIC(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	prior := s.finality.holderPrior
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	actKey, act, _, err := s.admission.inputs().nativeCurrent.nativeActivationParent(request.Binding.Token)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	unchanged := func(t *testing.T) {
		t.Helper()
		got, j := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, j)
	}
	control := func(t *testing.T) {
		t.Helper()
		i, err := prior.selectD01OriginalState(history.states, current, actKey, act)
		require.NoError(t, err)
		require.Equal(t, 2, i)
		unchanged(t)
	}
	control(t)

	// Obtain the exact leaf locators from the real committed native trie.
	// No logical record is planted or rewritten. A local backing read outage
	// is restored immediately after the refusal, before the intact control.
	account, err := w.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system, ok := account.(state.UserAccountHandler)
	require.True(t, ok)
	child, ok := system.DataTrie().(common.Trie)
	require.True(t, ok)
	require.NotNil(t, w.store.backing)
	for _, entry := range []struct {
		name string
		key  []byte
	}{
		{"current pointer", current.keys[0]},
		{"activation", actKey},
	} {
		t.Run(entry.name, func(t *testing.T) {
			proof, value, err := child.GetProof(entry.key)
			require.NoError(t, err)
			require.NotEmpty(t, value)
			require.Greater(t, len(proof), 1)
			leaf := proof[len(proof)-1]
			key := w.c.hasher.Compute(string(leaf))
			raw, err := w.store.backing.Get(key)
			require.NoError(t, err)
			require.Equal(t, leaf, raw)
			raw = bytes.Clone(raw)
			t.Cleanup(func() { require.NoError(t, w.store.backing.Put(key, raw)) })
			require.NoError(t, w.store.backing.Remove(key))
			index, err := prior.selectD01OriginalState(history.states, current, actKey, act)
			require.ErrorIs(t, err, errD01Enrollment)
			cause := qualY04AssertD01LocalHistoryCause(t, err)
			require.Equal(t, key, cause.GetKey())
			require.Equal(t, -1, index)
			unchanged(t)
			require.NoError(t, w.store.backing.Put(key, raw))
			control(t)
		})
	}
}

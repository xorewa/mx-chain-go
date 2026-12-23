package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// c17HolderAuthority installs a test-selected admission authority in place
// of the actual native writer, restoring the writer when the test ends. It
// models the component-scope (unit-only) authority the class owner keeps
// (holderNativeClassProof.go canonical: "the unit-only authority models
// retain their existing component scope").
//
// C20: the swap is kept on purpose. A fresh admission with the component
// authority installed through SetAuthority (newClaudeHolderWorld with
// writerAuthority=false) cannot produce the FINAL decision head these tests
// read: firstFinal's StageOwnedNativeDecision is refused with
// ErrHolderDecisionAdmission under that authority. The head has to be written
// under the native writer authority first. The reads depend only on the
// currently installed authority, so the swap reaches no state a SetAuthority
// install could not; it bypasses only the install-once order. This is the
// package (component) scope: the production factory always installs the
// native writer as the authority.
func c17HolderAuthority(t *testing.T, c *claudeHolderWorld, authority HolderDecisionAuthority) {
	t.Helper()
	c.a.mut.Lock()
	installed := c.a.authority
	c.a.authority = authority
	c.a.mut.Unlock()
	t.Cleanup(func() {
		c.a.mut.Lock()
		c.a.authority = installed
		c.a.mut.Unlock()
	})
}

// C17 (R58 coverage): outside the actual native writer authority, the final
// decision state takes its origin authority from the class inventory, never
// from the current raw head. An unavailable node-local authority stops this
// node with its cause; a content refusal, or an authority that does not match
// the current CEB's material, is the same refusal on every node.
func TestC17R58CurrentHolderFinalStateUsesInventoryOriginAuthorityOutsideTheNativeWriter(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, _, ctx := c.firstFinal(HolderFinancialCrimeDecision)
	defer c.clock.End(ctx)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)

	// Control under the actual native writer: the revision-2 association
	// supplies the authority and the history source is not consulted.
	head, decision, err := owner.canonical(ctx, view.Key)
	require.NoError(t, err)
	require.NotNil(t, head.associationAuthority)
	authority, err := c.codec.verifyHolderSuccessRead(view.Key, decision, c.a.codec.hasher.Compute(string(decision)),
		head.origin, c.success.read, c.a.args.Coordinator.SelfId())
	require.NoError(t, err)
	native, err := c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.NoError(t, err)
	require.NotEmpty(t, native.decisionEnvelope)

	c17HolderAuthority(t, c, c.in)
	f, err := owner.importer()
	require.NoError(t, err)
	require.False(t, owner.currentDecisionRead(f, view.Key), "precondition: not the native writer authority")
	c.success.origin = authority
	root, journal := qualSP224State(t, c.n.store)
	state, err := c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.NoError(t, err)
	require.EqualValues(t, 1, state.version)
	require.Equal(t, native.origin, state.origin)
	require.Equal(t, native.commitment, state.commitment)
	require.Equal(t, native.authority, state.authority)
	require.Empty(t, state.decisionEnvelope, "no association is read outside the native writer")
	require.Empty(t, state.certificateHash)

	for _, tc := range []struct {
		name     string
		cause    error
		class    vm.DRWAErrorClass
		wantSame bool
	}{
		{"content refusal", errClaudeHolderRollback, vm.DRWADeterministic, true},
		{"node-local unavailable", vm.DRWALocalRecordFault("c17 origin authority", errClaudeHolderRollback), vm.DRWANodeLocal, false},
	} {
		c.success.originErr = tc.cause
		got, e := c.writer.decision.CurrentHolderFinalState(ctx, view)
		c.success.originErr = nil
		require.Error(t, e, tc.name)
		require.Equal(t, tc.class, vm.ClassOfDRWAError(e), tc.name)
		if tc.wantSame {
			require.Same(t, ErrHolderDecisionAdmission, e, tc.name)
		} else {
			require.ErrorIs(t, e, errClaudeHolderRollback, tc.name)
		}
		require.Zero(t, got.version, tc.name)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*NativeHolderOriginAuthority)
	}{
		{"another authority version", func(a *NativeHolderOriginAuthority) { a.Version++ }},
		{"another CEB", func(a *NativeHolderOriginAuthority) { a.CEBHash = c.a.codec.hasher.Compute("c17/another CEB") }},
		{"another dependency", func(a *NativeHolderOriginAuthority) {
			a.DependencyHash = c.a.codec.hasher.Compute("c17/another dependency")
		}},
	} {
		other := authority
		tc.mutate(&other)
		c.success.origin = other
		got, e := c.writer.decision.CurrentHolderFinalState(ctx, view)
		require.Same(t, ErrHolderDecisionAdmission, e, tc.name)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), tc.name)
		require.Zero(t, got.version, tc.name)
	}
	c.success.origin = authority
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// C17 (R58 coverage): outside the native writer authority the first record
// of a promoting block still needs the inventory's first-record premise; and
// a native writer authority that is not this class's own writer has no
// success source, so no canonical head is returned.
func TestC17R58HolderCanonicalOutsideTheNativeWriterNeedsItsOwnPremises(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, _, ctx := c.firstFinal(HolderFinancialCrimeDecision)
	defer c.clock.End(ctx)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	_, _, err := owner.canonical(ctx, view.Key)
	require.NoError(t, err, "control under the native writer")
	root, journal := qualSP224State(t, c.n.store)

	t.Run("component authority without the first-record premise", func(t *testing.T) {
		c17HolderAuthority(t, c, c.in)
		head, raw, e := owner.canonical(ctx, view.Key)
		require.NoError(t, e, "control: the inventory premise holds")
		require.NotEmpty(t, raw)
		require.Nil(t, head.associationAuthority)
		c.history.first[string(view.Key)] = false
		defer func() { c.history.first[string(view.Key)] = true }()
		head, raw, e = owner.canonical(ctx, view.Key)
		require.Same(t, ErrHolderDecisionAdmission, e)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
		require.Empty(t, raw)
		require.Empty(t, head.commitment)
	})

	t.Run("another native writer authority", func(t *testing.T) {
		another, e := NewHolderNativeWriter(c.a)
		require.NoError(t, e)
		require.NotSame(t, c.writer, another)
		c17HolderAuthority(t, c, another)
		f, e := owner.importer()
		require.NoError(t, e)
		_, required, e := owner.nativeHolderSuccessSource(f)
		require.True(t, required)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission, "precondition: no success source for another writer")
		head, raw, e := owner.canonical(ctx, view.Key)
		require.Same(t, ErrHolderDecisionAdmission, e)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
		require.Empty(t, raw)
		require.Empty(t, head.commitment)
	})

	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

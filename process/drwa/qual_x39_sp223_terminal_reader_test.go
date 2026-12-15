package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

type x39TestOnlyRetainedPlan struct{ reads int }

func (s *x39TestOnlyRetainedPlan) IsInterfaceNil() bool { return s == nil }
func (s *x39TestOnlyRetainedPlan) ReadRetainedTerminalPlan(_, _, _ []byte) (terminalAdminPlan, terminalAdminPlanSource, ConvergenceBinding, error) {
	s.reads++
	return terminalAdminPlan{}, terminalAdminPlanSource{}, ConvergenceBinding{}, errTerminalEvidenceReadback
}

// SYNTHETIC-TEST: the original GAS is present; the retained B5 plan source is
// deliberately absent. No test-only shard value can substitute for it.
func TestQualX39SP223TerminalReaderRequiresRetainedPlanAndShardEvidence(t *testing.T) {
	f, commit, source, id := qualR50RetirementCommitFixture(t, syntheticBurnAndRetire)
	_, err := newNativeTerminalRetirementReader(f.g, commit.roots, nil, source)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	plan := &x39TestOnlyRetainedPlan{}
	reader, err := newNativeTerminalRetirementReader(f.g, commit.roots, plan, source)
	require.NoError(t, err)
	gate := &LocalDependencyGate{codec: f.g.codec, current: &currentLocalDependencies{}}
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRetirement, gate, 3)
	require.NoError(t, err)
	require.NoError(t, owner.BindTerminalRetirementReader(reader))
	require.Same(t, reader, owner.retirement)
	require.ErrorIs(t, owner.BindTerminalRetirementReader(reader), ErrNativeConvergenceFamilyUnavailable)
	action, err := f.g.readRetirementSingleton(f.p.token, id)
	require.NoError(t, err)
	b := ConvergenceBinding{Family: []byte(ConvergenceFamilyRetirement), Phase: []byte("TERMINAL_ATTESTATION"),
		Token: bytes.Clone(f.p.token), Action: bytes.Clone(id), Digest: bytes.Clone(action.digest)}
	require.ErrorIs(t, reader.verify(b), ErrNativeConvergenceFamilyUnavailable)
	require.Equal(t, 1, plan.reads, "the actual retained GAS payload reaches the plan source")
	b.Phase = []byte("WIND_DOWN_SEALED")
	require.ErrorIs(t, reader.verify(b), ErrNativeConvergenceFamilyUnavailable)
	require.Equal(t, 1, plan.reads, "a different phase cannot borrow terminal evidence")
}

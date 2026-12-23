package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC-TEST: these direct source branches check binding/refusal behavior.
// They do not establish an authenticated root/retirement first consumer.
type x71FailingRootSelection struct{ *x54TestOnlyRootSource }

func (*x71FailingRootSelection) ReadSelectedRoot() (RootSelectedRecord, error) {
	return RootSelectedRecord{}, ErrRootEffectivity
}

type x71RetainedPlanSelection struct {
	binding ConvergenceBinding
	err     error
}

func (*x71RetainedPlanSelection) IsInterfaceNil() bool { return false }
func (s *x71RetainedPlanSelection) ReadRetainedTerminalPlan(_, _, _ []byte) (terminalAdminPlan, terminalAdminPlanSource, ConvergenceBinding, error) {
	return terminalAdminPlan{}, terminalAdminPlanSource{}, s.binding, s.err
}

func TestQualX71SP223SelectedRootPhaseBranches(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRoot, f.owner.gate, 3)
	require.NoError(t, err)
	_, err = owner.rootTransition(f.proposal.token, "ROOT_FENCE_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)

	tr, _ := f.phase(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", true)
	_, binding, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	selected := &x54TestOnlyRootSource{}
	selected.selected.PhaseBindings[0] = binding
	owner.root = &RootNativeWriter{source: selected}
	got, err := owner.rootTransition(f.proposal.token, "ROOT_FENCE_ACK")
	require.NoError(t, err)
	require.Equal(t, tr.target, got.target)
	require.Equal(t, tr.context.predecessor, got.context.predecessor)
	_, err = (&nativeConvergencePhaseSource{owner: owner, phase: "ROOT_FENCE_ACK"}).phaseTransition(f.proposal.token)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable,
		"the synthetic selected record cannot substitute for the authenticated writer")
	_, err = owner.rootTransition([]byte("OTHER-abcdef"), "ROOT_FENCE_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	_, err = owner.rootTransition(f.proposal.token, "ROOT_CURRENT_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	selected.selected.PhaseBindings[0] = []byte("invalid")
	_, err = owner.rootTransition(f.proposal.token, "ROOT_FENCE_ACK")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	owner.root.source = &x71FailingRootSelection{x54TestOnlyRootSource: selected}
	_, err = owner.rootTransition(f.proposal.token, "ROOT_FENCE_ACK")
	require.ErrorIs(t, err, ErrRootEffectivity)
	unknown := *owner
	unknown.family = "unknown"
	_, err = (&nativeConvergencePhaseSource{owner: &unknown, phase: "ROOT_FENCE_ACK"}).phaseTransition(f.proposal.token)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	_, err = (*nativeConvergencePhaseSource)(nil).phaseTransition(f.proposal.token)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	_, err = (&nativeConvergencePhaseSource{owner: owner, phase: "ROOT_FENCE_ACK"}).phaseTransition(f.proposal.token)
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable,
		"a directly selected record cannot bypass the authenticated root writer")
}

func TestQualX71SP223RetainedRetirementPhaseBranches(t *testing.T) {
	f, commit, source, id := qualR50RetirementCommitFixture(t, syntheticBurnAndRetire)
	gate := &LocalDependencyGate{codec: f.g.codec, current: &currentLocalDependencies{}}
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRetirement, gate, 3)
	require.NoError(t, err)
	_, err = owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	action, err := f.g.readRetirementSingleton(f.p.token, id)
	require.NoError(t, err)
	binding := ConvergenceBinding{Family: []byte(ConvergenceFamilyRetirement), Phase: []byte("TERMINAL_ATTESTATION"),
		Token: bytes.Clone(f.p.token), Action: bytes.Clone(id), Digest: bytes.Clone(action.digest),
		Lineage: bytes.Clone(id), Predecessor: bytes.Clone(action.digest)}
	plan := &x71RetainedPlanSelection{binding: binding}
	reader, err := newNativeTerminalRetirementReader(f.g, commit.roots, plan, source)
	require.NoError(t, err)
	owner.retirement = reader
	got, err := owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.NoError(t, err)
	require.Equal(t, binding.Predecessor, got.context.predecessor)
	plan.err = errTerminalEvidenceReadback
	_, err = owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	plan.err = nil
	plan.binding.Token = []byte("OTHER-abcdef")
	_, err = owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	_, err = owner.retirementTransition(f.p.token, "WIND_DOWN_SEALED")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	plan.binding = binding
	plan.binding.Family = []byte(ConvergenceFamilyCEB)
	_, err = owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	plan.binding = binding
	plan.binding.Lineage = nil
	_, err = owner.retirementTransition(f.p.token, "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
	plan.binding = binding
	_, err = owner.retirementTransition([]byte("OTHER-abcdef"), "TERMINAL_ATTESTATION")
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
}

func TestQualX71SP223NativePhaseHeadRefusals(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation,
		ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence} {
		t.Run(family, func(t *testing.T) {
			f, selected := x71JoinedFamilyHead(t, family)
			owner, err := NewNativeConvergenceRecordOwner(family, f.owner.gate, 3)
			require.NoError(t, err)
			phase := string(selected.context.phase)
			_, err = (&nativeConvergencePhaseSource{owner: owner, phase: phase}).phaseTransition(selected.token)
			require.NoError(t, err)
			_, err = (&nativeConvergencePhaseSource{owner: owner, phase: "unselected-phase"}).phaseTransition(selected.token)
			require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
			_, err = (&nativeConvergencePhaseSource{owner: owner, phase: phase}).phaseTransition([]byte("OTHER-abcdef"))
			require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
			if family == ConvergenceFamilyCEB || family == ConvergenceFamilyContinuation {
				_, err = owner.requalificationTransition(nil, phase)
			} else {
				_, err = owner.recoveryTransition(nil, phase)
			}
			require.Error(t, err, "an absent token cannot select a native head")
			var key []byte
			if family == ConvergenceFamilyCEB || family == ConvergenceFamilyContinuation {
				key, err = requalificationRecordKey(f.owner.gate.codec, selected.token)
			} else {
				key, err = recoveryRecordKey(f.owner.gate.codec, selected.token)
			}
			require.NoError(t, err)
			f.node.put(key, []byte("malformed native head"))
			_, err = (&nativeConvergencePhaseSource{owner: owner, phase: phase}).phaseTransition(selected.token)
			require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
		})
	}
}

// Round 58 moved the two CEB predecessors. The imported native source must
// follow the current writer and verifier instead of selecting the old phases.
func TestQualY20NativeCEBSourceUsesCurrentPredecessors(t *testing.T) {
	f := qualRequalNew(t, 1, "OPEN")
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.leg("PREPARED", ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN")
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	_, err = owner.requalificationTransition(f.proposal.token, "ADMIN_QUIESCENCE_ACK")
	require.NoError(t, err)
	f.leg("ADMIN_DRAINED", ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK")
	_, err = owner.requalificationTransition(f.proposal.token, "PREPARED_ACK")
	require.NoError(t, err)
}

// An unavailable native head is a node-local fault. The CEB recovery head
// cannot silently substitute for that failed read of the selected head.
func TestQualY20NativeCEBSourceDoesNotFallbackOnReadFault(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	key, err := requalificationRecordKey(f.owner.gate.codec, f.proposal.token)
	require.NoError(t, err)
	cause := errors.New("test-only selected head read fault")
	base := f.node.store.AccountsAdapter
	fault := &y13RecoveryReadFault{AccountsAdapter: base, key: key,
		cause: vm.DRWALocalRecordFault("Y20 native phase source", ErrNativeConvergenceFamilyUnavailable, cause)}
	f.node.store.AccountsAdapter = fault
	t.Cleanup(func() { f.node.store.AccountsAdapter = base })
	_, err = (&nativeConvergencePhaseSource{owner: owner, phase: "DRWAQuiescenceAck"}).phaseTransition(f.proposal.token)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, vm.DRWAOriginalError(err), cause)
	require.Equal(t, 1, fault.reads)
}

// A failed native GAS aggregate read is local to the executing node. The
// retirement first consumer must retain that class instead of treating the
// aggregate as an absent deterministic candidate.
func TestQualY20RetirementPhaseSourceKeepsAggregateReadFault(t *testing.T) {
	f, _, _, _ := qualR50RetirementCommitFixture(t, syntheticBurnAndRetire)
	gate := &LocalDependencyGate{codec: f.g.codec, current: &currentLocalDependencies{}}
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRetirement, gate, 3)
	require.NoError(t, err)
	owner.retirement = &NativeTerminalRetirementReader{gas: f.g, plans: &x71RetainedPlanSelection{}}
	key, err := f.g.key("active", f.g.domain, f.p.token)
	require.NoError(t, err)
	cause := errors.New("test-only retirement aggregate read fault")
	base := f.g.codec.state.accounts
	fault := &y13RecoveryReadFault{AccountsAdapter: base, key: key,
		cause: vm.DRWALocalRecordFault("Y20 retirement aggregate", ErrNativeConvergenceFamilyUnavailable, cause)}
	f.g.codec.state.accounts = fault
	t.Cleanup(func() { f.g.codec.state.accounts = base })
	_, err = (&nativeConvergencePhaseSource{owner: owner, phase: "TERMINAL_ATTESTATION"}).phaseTransition(f.p.token)
	require.Equal(t, 1, fault.reads)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, vm.DRWAOriginalError(err), cause)
}

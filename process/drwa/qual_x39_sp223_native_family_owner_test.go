package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func x39SyntheticIdleRecovery(f *qualRequalificationFixture) []byte {
	f.t.Helper()
	key, err := recoveryRecordKey(f.owner.gate.codec, f.proposal.token)
	require.NoError(f.t, err)
	idle, err := (recoveryHead{token: f.proposal.token, sourceEpoch: 1, sourceHash: f.genesis.hash,
		sourceLRC: "SETUP", phase: "IDLE"}).encode(f.owner.gate.codec)
	require.NoError(f.t, err)
	f.node.put(key, idle)
	return key
}

// SYNTHETIC-TEST: the requalification fixture's canonical and authority
// oracles are synthetic. The owner reads the actual protected CEB and head
// records written by that fixture, through its native local dependency gate.
func TestQualX39SP223NativeCEBFamilyOwner(t *testing.T) {
	_, absent := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, nil, 3)
	require.ErrorIs(t, absent, ErrNativeConvergenceFamilyUnavailable)
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	key := x39SyntheticIdleRecovery(f)
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	tr, _ := f.phase(ConvergenceFamilyCEB, "CLOSURE_ACK", true)
	_, raw, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	b, err := decodeConvergenceBinding(f.owner.gate.codec, raw)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*b))

	mutations := []struct {
		name string
		edit func(*ConvergenceBinding)
	}{
		{"wrong action", func(v *ConvergenceBinding) { v.Action = bytes.Repeat([]byte{0x55}, len(v.Action)) }},
		{"wrong set", func(v *ConvergenceBinding) { v.RequiredSet = bytes.Repeat([]byte{0x55}, len(v.RequiredSet)) }},
		{"wrong predecessor", func(v *ConvergenceBinding) { v.Predecessor = bytes.Repeat([]byte{0x55}, len(v.Predecessor)) }},
		{"wrong family", func(v *ConvergenceBinding) { v.Family = []byte(ConvergenceFamilyContinuation) }},
		{"wrong target", func(v *ConvergenceBinding) { v.Target = bytes.Repeat([]byte{0x55}, len(v.Target)) }},
		{"wrong version", func(v *ConvergenceBinding) { v.Version++ }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			changed := *b
			tc.edit(&changed)
			require.ErrorIs(t, owner.VerifyTransition(changed), ErrNativeConvergenceFamilyUnavailable)
		})
	}
	for _, family := range []string{ConvergenceFamilyRoot, ConvergenceFamilyRetirement} {
		blocked, err := NewNativeConvergenceRecordOwner(family, f.owner.gate, 3)
		require.NoError(t, err)
		changed := *b
		changed.Family = []byte(family)
		require.ErrorIs(t, blocked.VerifyTransition(changed), ErrNativeConvergenceFamilyUnavailable)
		if family == ConvergenceFamilyRetirement {
			for _, phase := range []string{"WIND_DOWN_PREPARATION", "WIND_DOWN_SEALED", "TERMINAL_ATTESTATION"} {
				changed.Phase = []byte(phase)
				require.ErrorIs(t, blocked.VerifyTransition(changed), ErrNativeConvergenceFamilyUnavailable,
					"an installed retirement slot cannot borrow a CEB head for %s", phase)
			}
		}
	}
	for _, held := range []string{"PLANE", "RELEASE_PROFILE", "EMERGENCY_CROSSING"} {
		_, err := NewNativeConvergenceRecordOwner(held, f.owner.gate, 3)
		require.True(t, errors.Is(err, ErrNativeConvergenceFamilyUnavailable))
	}
	f.node.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN"))
	require.ErrorIs(t, owner.VerifyTransition(*b), ErrNativeConvergenceFamilyUnavailable,
		"a stale lifecycle cannot authorize the phase")
	f.node.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "REQUALIFYING"))
	f.node.put(key, nil)
	require.ErrorIs(t, owner.VerifyTransition(*b), ErrNativeConvergenceFamilyUnavailable,
		"a missing recovery head cannot stand for an inactive recovery")
}

// SYNTHETIC-TEST: a lawful cancellation is performed by the existing test
// records owner; the new family owner only authenticates its native head.
func TestQualX39SP223NativeCancellationFamilyOwner(t *testing.T) {
	f := qualRequalNew(t, 0, "SETUP_SEALED")
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	f.local("CANCELLED")
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyContinuation, f.owner.gate, 3)
	require.NoError(t, err)
	tr, _ := f.phase(ConvergenceFamilyContinuation, "cancellation-fence", true)
	_, raw, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	b, err := decodeConvergenceBinding(f.owner.gate.codec, raw)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*b))
	wrong := *b
	wrong.Target = bytes.Repeat([]byte{0x55}, len(b.Target))
	require.ErrorIs(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
}

// SYNTHETIC-TEST: the loss, authority and finality oracles belong to the
// recovery fixture. The rebind family owner reads its actual protected head.
func TestQualX39SP223NativeRebindFamilyOwner(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	f.startRecovery()
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRebindFence, f.owner.gate, 3)
	require.NoError(t, err)
	tr, _ := f.phaseRecovery("CLOSED", true)
	_, raw, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	b, err := decodeConvergenceBinding(f.owner.gate.codec, raw)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*b))
	wrong := *b
	wrong.Predecessor = bytes.Repeat([]byte{0x44}, len(b.Predecessor))
	require.ErrorIs(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
	wrong = *b
	wrong.Phase = []byte("FENCE_CLEAR_ACK")
	require.ErrorIs(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
}

// SYNTHETIC-TEST: after the fixture installs the target CEB, the recovery
// family's current ACK must bind that new native current pointer, not the
// source CEB that its immutable plan retained.
func TestQualX39SP223NativeRecoveryCurrentFamilyOwner(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	f.startRecovery()
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT"} {
		tr, receipt := f.phaseRecovery(next, false)
		require.NoError(t, f.p.advance(f.ctx, f.genesis.body.token, f.action, next, receipt, qualRequalEvidence(), tr), next)
	}
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRecoveryCEB, f.owner.gate, 3)
	require.NoError(t, err)
	tr, _ := f.phaseRecovery("CONVERGED", true)
	_, raw, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	b, err := decodeConvergenceBinding(f.owner.gate.codec, raw)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*b))
	wrong := *b
	wrong.Version++
	require.ErrorIs(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
}

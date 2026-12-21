package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

func x39SyntheticNativeFirstConsumer(t *testing.T, accounts state.AccountsAdapter, codec *registrationRecords,
	family string, owner *NativeConvergenceRecordOwner) *ConvergenceHost {
	t.Helper()
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: accounts, Records: codec,
		Reader: &canonicalResultReader{}, Block: &sp223Block{}, Limits: sp223Ample(), EvidenceBytes: 4096,
		Owners: map[string]ConvergenceFamilyOwner{family: owner}})
	require.NoError(t, err)
	return host
}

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

// SYNTHETIC-TEST: the native head commits one ordered admin step whose
// ACK_SET is only shards 0 and 2. The production host must consume that
// specific step and lineage, without treating the subset as an all-shard
// closure or accepting an uncommitted replacement set.
func TestQualX39SP223NativeAdminSubsetFirstConsumer(t *testing.T) {
	f := qualRequalNew(t, 1, "OPEN")
	plan, err := decodeRequalificationPlan(f.owner.gate.codec, f.proposal.payload)
	require.NoError(t, err)
	ids := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 2})
	subset := sp226Hash(ids)
	step := plan.steps[0]
	f.proposal.payload = qualRecordFrame(binary.BigEndian.AppendUint64(nil, plan.sourceEpoch), plan.sourceHash,
		qualRecordFrame(plan.targetBody, qualRecordFrame(qualRecordFrame(step.operation, step.subject, step.before, step.after, subset))))
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	h := f.head()
	lineage := qualRecordFrame(qualRecordFrame(h.action, binary.BigEndian.AppendUint64(nil, h.generation)),
		binary.BigEndian.AppendUint64(nil, h.step))
	tr := convergenceTransition{action: h.action, digest: h.digest, token: h.token, target: h.targetHash,
		dependencies: h.dependencies, version: h.targetEpoch, shards: []uint32{0, 2}, requiredSet: subset,
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilyCEB), phase: []byte("REQUALIFICATION_ADMIN"),
			lineage: lineage, predecessor: h.receipt}}
	_, raw, err := f.owner.phases.encode(tr)
	require.NoError(t, err)
	b, err := decodeConvergenceBinding(f.owner.gate.codec, raw)
	require.NoError(t, err)
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	host := x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec, ConvergenceFamilyCEB, owner)
	require.NoError(t, host.VerifyTransition(raw), "installed first consumer must accept the committed subset")
	require.True(t, canonicalShardSubset([]uint32{0, 2}, 3))
	for _, malformed := range [][]uint32{nil, {0, 1, 2, 3}, {2, 0}, {0, 0}, {0, 3}} {
		require.False(t, canonicalShardSubset(malformed, 3))
	}
	for name, edit := range map[string]func(*ConvergenceBinding){
		"foreign ACK_SET": func(v *ConvergenceBinding) { v.RequiredSet = bytes.Repeat([]byte{0x55}, len(v.RequiredSet)) },
		"prior step": func(v *ConvergenceBinding) {
			v.Lineage = qualRecordFrame(h.action, binary.BigEndian.AppendUint64(nil, h.generation))
		},
		"wrong shard":     func(v *ConvergenceBinding) { v.Shards = []uint32{0, 1} },
		"duplicate shard": func(v *ConvergenceBinding) { v.Shards = []uint32{0, 0} },
		"future shard":    func(v *ConvergenceBinding) { v.Shards = []uint32{0, 3} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *b
			edit(&changed)
			require.ErrorIs(t, owner.VerifyTransition(changed), ErrNativeConvergenceFamilyUnavailable)
		})
	}
	foreign := *b
	foreign.Shards = []uint32{0, 1}
	foreign.RequiredSet = sp226Hash(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}))
	require.ErrorIs(t, owner.VerifyTransition(foreign), ErrNativeConvergenceFamilyUnavailable,
		"a well-formed but uncommitted ACK_SET cannot replace the retained plan step")
}

// SYNTHETIC-TEST: ordered admin completion and the legacy nil-context current
// ACK remain separate native CEB phases after the exact admin step.
func TestQualX39SP223NativeCEBAdminAndCurrentPhases(t *testing.T) {
	f := qualRequalNew(t, 1, "OPEN")
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	f.leg("DRAINED", ConvergenceFamilyCEB, "DRWAQuiescenceAck")
	f.local("PREPARED")
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	before := f.head()
	fullSet := sp226Hash(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}))
	premature := convergenceTransition{action: before.action, digest: before.digest, token: before.token,
		target: before.targetHash, dependencies: before.dependencies, version: before.targetEpoch,
		shards: []uint32{0, 1, 2}, requiredSet: fullSet,
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilyCEB), phase: []byte("ADMIN_QUIESCENCE_ACK"),
			lineage: qualRecordFrame(before.action, binary.BigEndian.AppendUint64(nil, before.generation)), predecessor: before.receipt}}
	_, raw, err := f.owner.phases.encode(premature)
	require.NoError(t, err)
	require.ErrorIs(t, owner.VerifyTransition(*mustX39NativeBinding(t, f.owner.gate.codec, raw)),
		ErrNativeConvergenceFamilyUnavailable, "admin quiescence cannot borrow the unfinished plan ACK_SET")
	f.leg("PREPARED", ConvergenceFamilyCEB, "REQUALIFICATION_ADMIN")
	quiescence, receipt := f.phase(ConvergenceFamilyCEB, "ADMIN_QUIESCENCE_ACK", false)
	_, raw, err = f.owner.phases.encode(*quiescence)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*mustX39NativeBinding(t, f.owner.gate.codec, raw)))
	f.advance("ADMIN_DRAINED", quiescence, receipt)
	f.leg("READY", ConvergenceFamilyCEB, "PREPARED_ACK")
	current, _ := f.phase(ConvergenceFamilyCEB, "CURRENT_ACK", true)
	_, raw, err = f.owner.phases.encode(*current)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*mustX39NativeBinding(t, f.owner.gate.codec, raw)))
}

func mustX39NativeBinding(t *testing.T, codec *registrationRecords, raw []byte) *ConvergenceBinding {
	t.Helper()
	b, err := decodeConvergenceBinding(codec, raw)
	require.NoError(t, err)
	return b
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
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, f.node.store, func() error { return owner.VerifyTransition(*b) }, "convergence family VerifyTransition")
	require.NoError(t, x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec,
		ConvergenceFamilyCEB, owner).VerifyTransition(raw))
	root, journal := f.node.root(), f.node.store.JournalLen()
	for _, token := range [][]byte{nil, []byte("TOKEN-abcdee")} {
		invalid := *b
		invalid.Token = token // TEST-ONLY: malformed or absent retained requalification head.
		require.ErrorIs(t, owner.verifyRequalification(invalid), ErrNativeConvergenceFamilyUnavailable)
	}
	require.Equal(t, root, f.node.root())
	require.Equal(t, journal, f.node.store.JournalLen())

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
		phase := "ROOT_FENCE_ACK"
		if family == ConvergenceFamilyRetirement {
			phase = "WIND_DOWN_SEALED"
		}
		first := *tr
		context := *tr.context
		context.family, context.phase = []byte(family), []byte(phase)
		first.context = &context
		_, firstRaw, err := f.owner.phases.encode(first)
		require.NoError(t, err)
		require.ErrorIs(t, x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec,
			family, blocked).VerifyTransition(firstRaw), ErrNativeConvergenceFamilyUnavailable)
		if family == ConvergenceFamilyRetirement {
			for _, phase := range []string{"WIND_DOWN_PREPARATION", "WIND_DOWN_SEALED", "TERMINAL_ATTESTATION"} {
				changed.Phase = []byte(phase)
				require.ErrorIs(t, blocked.VerifyTransition(changed), ErrNativeConvergenceFamilyUnavailable,
					"an installed retirement slot cannot borrow a CEB head for %s", phase)
			}
		}
	}
	noContinuation := *b
	noContinuation.Phase = []byte("continuation")
	require.ErrorIs(t, owner.VerifyTransition(noContinuation), ErrNativeConvergenceFamilyUnavailable,
		"a CEB closure head cannot create a continuation entitlement")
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
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, f.node.store, func() error { return owner.VerifyTransition(*b) }, "convergence family VerifyTransition")
	require.NoError(t, x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec,
		ConvergenceFamilyContinuation, owner).VerifyTransition(raw))
	wrong := *b
	wrong.Target = bytes.Repeat([]byte{0x55}, len(b.Target))
	requireR57Deterministic(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
	retirement, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRetirement, f.owner.gate, 3)
	require.NoError(t, err)
	crossing := *b
	crossing.Family, crossing.Phase = []byte(ConvergenceFamilyRetirement), []byte("WIND_DOWN_SEALED")
	require.ErrorIs(t, retirement.VerifyTransition(crossing), ErrNativeConvergenceFamilyUnavailable,
		"a lawful cancellation cannot supply the retirement-owned seal or its missing native evidence")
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
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, f.node.store, func() error { return owner.VerifyTransition(*b) }, "convergence family VerifyTransition")
	require.NoError(t, x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec,
		ConvergenceFamilyRebindFence, owner).VerifyTransition(raw))
	wrong := *b
	wrong.Predecessor = bytes.Repeat([]byte{0x44}, len(b.Predecessor))
	requireR57Deterministic(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
	wrong = *b
	wrong.Phase = []byte("FENCE_CLEAR_ACK")
	requireR57Deterministic(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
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
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, f.node.store, func() error { return owner.VerifyTransition(*b) }, "convergence family VerifyTransition")
	require.NoError(t, x39SyntheticNativeFirstConsumer(t, f.node.store, f.owner.gate.codec,
		ConvergenceFamilyRecoveryCEB, owner).VerifyTransition(raw))
	root, journal := f.node.root(), f.node.store.JournalLen()
	invalid := *b
	invalid.Token = nil
	require.ErrorIs(t, owner.verifyRecovery(invalid), ErrNativeConvergenceFamilyUnavailable)
	invalid.Token = []byte("TOKEN-abcdee") // TEST-ONLY valid token ID with no retained recovery head.
	require.ErrorIs(t, owner.verifyRecovery(invalid), ErrNativeConvergenceFamilyUnavailable)
	ceb, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	require.ErrorIs(t, ceb.verifyRecovery(*b), ErrNativeConvergenceFamilyUnavailable,
		"a recovery head cannot supply a CEB quiescence phase")
	require.Equal(t, root, f.node.root())
	require.Equal(t, journal, f.node.store.JournalLen())
	wrong := *b
	wrong.Version++
	requireR57Deterministic(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
}

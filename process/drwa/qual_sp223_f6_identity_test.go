package drwa

import (
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The catalogue has exact experimental family/phase pairs. A phase is not
// interchangeable even when the action and lineage are identical. This is a
// codec/catalogue check, not evidence that each family has a native owner.
func TestQualSP223F6AllRegisteredIdentityNamespaces(t *testing.T) {
	w := sp223New(t, sp223Ample())
	catalogue := map[string][]string{
		"BOOTSTRAP_READINESS":                       {"TYPE_PROFILE_READINESS"},
		"SETUP_LIFECYCLE":                           {"SETUP_READY_ACK", "SETUP_ADMIN_ACK", "SETUP_SEALED", "DRWAQuiescenceAck", "OPEN"},
		"CEB_CURRENTIZATION":                        {"CLOSURE_ACK", "DRWAQuiescenceAck", "REQUALIFICATION_ADMIN", "ADMIN_QUIESCENCE_ACK", "PREPARED_ACK", "CURRENT_ACK", "continuation"},
		"requalification continuation/cancellation": {"cancellation-fence", "CLOSURE_ACK", "DRWAQuiescenceAck", "CURRENT_ACK", "continuation"},
		"RECOVERY_CEB":                              {"PREPARED_ACK", "CURRENT_ACK"},
		"RECOVERY_REBIND_FENCE":                     {"FENCE_ACTIVATION_ACK", "FENCE_CLEAR_ACK"},
		"ROOT_SUCCESSION":                           {"ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK"},
		"RETIREMENT":                                {"WIND_DOWN_PREPARATION", "WIND_DOWN_SEALED", "TERMINAL_ATTESTATION"},
	}
	require.Len(t, convergenceFamilies, len(catalogue))
	keys := make(map[string]struct{})
	for family, phases := range catalogue {
		require.Len(t, convergenceFamilies[family].phases, len(phases))
		for _, phase := range phases {
			require.Contains(t, convergenceFamilies[family].phases, phase)
			tr := w.transition(family, phase, 7, false)
			key, binding, err := w.records.encode(tr)
			require.NoError(t, err)
			fields := [][]byte{[]byte(family), tr.action, []byte(phase)}
			if tr.context != nil {
				fields = append(fields, tr.context.lineage)
			}
			identity := qualRecordFrame(fields...)
			require.Equal(t, append([]byte(convergencePrefix), identity...), key)
			decoded, _, err := w.host.admitted(binding)
			require.NoError(t, err)
			id, err := w.host.identity(decoded)
			require.NoError(t, err)
			require.Equal(t, w.hasher.Compute(string(identity)), id)
			require.NotContains(t, keys, string(id))
			keys[string(id)] = struct{}{}
		}
	}
	require.Len(t, keys, 29)
}

// Real setup family owner and exact current dependency gate. The test's
// seal helper drives the setup operations and native shard owners; its admin
// verifier and finality environment are synthetic (see the helper).
func TestQualSP223F6SetupIdentityAcrossNativeSeal(t *testing.T) {
	o, _, _ := sp238SSealedOps(t)
	w := o.m
	token := w.token()
	ready := sp238SReady(t, w.ceb)
	require.ErrorIs(t, w.host.VerifyTransition(ready), ErrLifecycleSeal,
		"the former readiness phase no longer authorizes a new transition")

	// The seal and the quiescence use one action and lineage but distinct
	// phase keys. Both require the same exact current CEB and configured set.
	phases := [][3]string{
		{"SETUP_SEALED", "SETUP_SEALED", "SETUP"},
		{"DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED"},
	}
	var keys [][]byte
	for _, states := range phases {
		tr, err := w.origin.transition(token, states[0])
		require.NoError(t, err)
		key, binding, err := w.records.encode(tr)
		require.NoError(t, err)
		require.Equal(t, sp238SBinding(w.ceb, states[0], states[1], states[2], w.ceb.commitment(t)), binding)
		require.NoError(t, w.host.VerifyTransition(binding))
		decoded, err := w.host.decode(binding)
		require.NoError(t, err)
		require.NoError(t, w.gate.VerifyTransition(*decoded))
		require.Equal(t, w.meta.hasher.Compute(string(qualRecordFrame(
			binary.BigEndian.AppendUint32(nil, 0), binary.BigEndian.AppendUint32(nil, 1), binary.BigEndian.AppendUint32(nil, 2)))), decoded.RequiredSet)
		keys = append(keys, key)
	}
	require.NotEqual(t, keys[0], keys[1])
}

// The round-18 pre-seal admin phase uses the native setup origin, shard
// producer, paired-item presenter, and retained carrier funding. The fence
// and completeness predicates remain fixtures until their owner supplies
// the actual native sources. Do not count this as a lawful admin census.
func TestQualSP223F6PreSealAdminIdentityAndLag(t *testing.T) {
	w := sp238SSetupMetaNew(t, "preserve-and-close")
	token := w.token()
	w.origin.RequirePreSealAdminPhase()
	fence := &f1PreSealSource{}
	require.NoError(t, w.origin.SetPreSealAdminFence(fence))
	source, check, err := w.origin.Phase("SETUP_ADMIN_ACK")
	require.NoError(t, err)
	require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, "SETUP_ADMIN_ACK", source, check))

	ready := sp238SReady(t, w.ceb)
	readyCalls := w.open("SETUP_READY_ACK")
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 40, func(s *sp238SSetupShard) {
			s.deliver(s.setup(false).Function(), readyCalls[id])
		})
		require.NoError(t, w.present("SETUP_READY_ACK", s, sp238SItemKey(convergenceAckPrefix, ready),
			[][]byte{s.evidence(t, sp238SItemKey(setupReadinessStatePrefix, ready))}))
		_, outcome, err := w.origin.Outcome(sp237Callback(id, s.outputs[0]))
		require.NoError(t, err)
		require.True(t, outcome.Applied)
	}
	calls := w.open("SETUP_ADMIN_ACK")
	tr, err := source.phaseTransition(token)
	require.NoError(t, err)
	key, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	expected := sp238SBinding(w.ceb, "SETUP_ADMIN_ACK", "SETUP", "SETUP", w.ceb.commitment(t))
	require.Equal(t, expected, binding)
	action := w.meta.hasher.Compute(string(qualRecordFrame([]byte("SETUP_LIFECYCLE"), token,
		binary.BigEndian.AppendUint64(nil, w.ceb.body.epoch), w.ceb.hash)))
	lineage := qualRecordFrame(token, binary.BigEndian.AppendUint64(nil, w.ceb.body.epoch), w.ceb.hash)
	require.Equal(t, append([]byte(convergencePrefix), qualRecordFrame([]byte("SETUP_LIFECYCLE"), action,
		[]byte("SETUP_ADMIN_ACK"), lineage)...), key)
	require.NotEqual(t, ready, binding)
	require.NoError(t, w.host.VerifyTransition(binding))

	ackKey := sp238SItemKey(convergenceAckPrefix, binding)
	stateKey := sp238SItemKey(setupPreSealAdminPrefix, binding)
	for n, id := range []uint32{2, 0, 1} {
		progress, err := w.records.load(key, binding, 3)
		require.NoError(t, err)
		require.False(t, progress.full())
		require.Equal(t, n, w.credited(tr))
		s := w.shard(id, 41+uint64(n), func(s *sp238SSetupShard) {
			owner := s.setup(false)
			require.NoError(t, owner.SetPreSealAdminSource(&f1PreSealSource{}))
			s.deliver(owner.Function(), readyCalls[id])
			s.deliver(owner.Function(), calls[id])
		})
		evidence := [][]byte{s.evidence(t, stateKey)}
		require.NoError(t, w.present("SETUP_ADMIN_ACK", s, ackKey, evidence))
		require.Equal(t, n+1, w.credited(tr))
		require.NoError(t, w.present("SETUP_ADMIN_ACK", s, ackKey, evidence))
		require.Equal(t, n+1, w.credited(tr), "identical credit remains monotonic across duplicate delivery")
		_, outcome, err := w.origin.Outcome(sp237Callback(id, s.outputs[1]))
		require.NoError(t, err)
		require.True(t, outcome.Applied)
		_, err = w.meta.store.Commit()
		require.NoError(t, err)
	}
	progress, err := w.records.load(key, binding, 3)
	require.NoError(t, err)
	require.True(t, progress.full())
	w.refused("same phase cannot open again", func() error {
		_, err := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_ADMIN_ACK", 1000)
		return err
	})
}

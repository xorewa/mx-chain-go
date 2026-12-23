package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 R58: a stored emergency candidate is the one canonical ten-field frame.
// A previous version or CEB epoch that is not exactly eight bytes is refused
// with the exact deterministic sentinel, and a deterministic profile denial
// at the candidate's own re-encoding stays that exact sentinel, unwrapped.
func TestC17R58EmergencyCandidateDecodeRefusesNonCanonicalFields(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	o := w.o
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	candidate, _, err := o.proposal(w.proposal(s, EmergencyInitialize, 0))
	require.NoError(t, err)
	raw, err := o.encodeCandidate(candidate)
	require.NoError(t, err)
	decoded, err := o.decodeCandidate(raw)
	require.NoError(t, err, "control: the canonical candidate decodes")
	require.Equal(t, candidate.operation, decoded.operation)
	require.Equal(t, candidate.previousVersion, decoded.previousVersion)
	require.Equal(t, candidate.context.CEBEpoch, decoded.context.CEBEpoch)
	root, journal := w.n.root(), w.n.store.JournalLen()

	fields, err := o.codec.unframe(raw, 10)
	require.NoError(t, err)
	for name, mutate := range map[string]func([][]byte){
		"short previous version": func(f [][]byte) { f[2] = f[2][1:] },
		"long previous version":  func(f [][]byte) { f[2] = binary.BigEndian.AppendUint64([]byte{0}, candidate.previousVersion) },
		"short CEB epoch":        func(f [][]byte) { f[4] = f[4][:4] },
		"empty CEB epoch":        func(f [][]byte) { f[4] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			copied := append([][]byte(nil), fields...)
			mutate(copied)
			body, e := o.codec.frame(copied...)
			require.NoError(t, e)
			_, e = o.decodeCandidate(body)
			require.Same(t, ErrEmergencyHead, e)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
			require.False(t, vm.IsDRWAHookFailure(e))
		})
	}

	original := o.args.Policy
	defer func() { o.args.Policy = original }()
	denial := errors.New("selected emergency profile denied at candidate re-encoding")
	policy := &y04EmergencyPolicyFault{EmergencyHeadPolicy: original, at: 2, err: denial}
	o.args.Policy = policy
	_, err = o.decodeCandidate(raw)
	require.Equal(t, 2, policy.calls, "the head decodes first; the candidate's re-encoding reads the profile again")
	require.Same(t, ErrEmergencyHead, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, vm.IsDRWAHookFailure(err))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The O201 vectors are detached codec data, not proof of a native action,
// applied plane, final ACK, release readiness or permission to resume.
func TestQualF1Pkg583DetachedNetworkBindingReadback(t *testing.T) {
	_, v := f2NetworkPlaneVectors(t)
	store := qualRegistrationStore(t, 0)
	records := sp238Gate(t, store).codec
	before, journal := qualSP224State(t, store)
	c, err := newNetworkPlaneCodec(records, v("plane_enter_fail_safe", "network_domain"), 3)
	require.NoError(t, err)
	for _, group := range []string{"plane_enter_fail_safe", "release_readiness", "plane_exit_normal"} {
		t.Run(group, func(t *testing.T) {
			envelope, raw := v(group, "gas_envelope"), v(group, "convergence_binding")
			wantEnvelope, wantRaw := bytes.Clone(envelope), bytes.Clone(raw)
			action, binding, err := c.verifyBinding(envelope, raw)
			require.NoError(t, err)
			wantAction, wantBinding, err := c.verifyBinding(wantEnvelope, wantRaw)
			require.NoError(t, err)
			require.Equal(t, v(group, "gas_action_id"), action.id)
			require.Equal(t, v(group, "gas_payload_digest"), action.digest)
			require.Equal(t, v(group, "prior_control_commitment"), action.prior)
			require.Equal(t, v(group, "dependencies_commitment"), action.dependencies)
			require.Equal(t, v(group, "target_commitment"), action.target)
			require.Equal(t, wantRaw, binding.raw)
			require.Equal(t, v(group, "gas_action_id"), binding.action)
			require.Equal(t, v(group, "gas_payload_digest"), binding.digest)
			require.Equal(t, v(group, "target_commitment"), binding.target)
			require.Equal(t, v(group, "dependencies_commitment"), binding.dependencies)
			require.Equal(t, v(group, "prior_control_commitment"), binding.prior)

			if group == "release_readiness" {
				require.Empty(t, action.release)
			} else {
				require.Len(t, action.release, 32)
				action.release[0] ^= 1
			}
			for _, field := range [][]byte{action.id, action.digest, action.prior, action.target,
				action.dependencies, binding.action, binding.digest,
				binding.prior, binding.target, binding.dependencies, binding.raw} {
				require.NotEmpty(t, field)
				field[0] ^= 1
			}
			require.Equal(t, wantEnvelope, envelope)
			require.Equal(t, wantRaw, raw)
			againAction, againBinding, err := c.verifyBinding(envelope, raw)
			require.NoError(t, err)
			require.Equal(t, wantAction, againAction)
			require.Equal(t, wantBinding, againBinding)
			require.Equal(t, v(group, "gas_action_id"), againBinding.action)
			require.Equal(t, v(group, "gas_payload_digest"), againBinding.digest)
			require.Equal(t, v(group, "target_commitment"), againBinding.target)
			require.Equal(t, v(group, "dependencies_commitment"), againBinding.dependencies)
			require.Equal(t, v(group, "prior_control_commitment"), againBinding.prior)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

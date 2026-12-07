package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/stretchr/testify/require"
)

func f2NetworkPlaneVectors(t *testing.T) (map[string]json.RawMessage, func(string, string) []byte) {
	t.Helper()
	data, err := os.ReadFile("../../testscommon/testdata/drwa/p12/network_plane_owner201.json")
	require.NoError(t, err)
	var vectors map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &vectors))
	return vectors, func(group, field string) []byte {
		var value string
		if group == "" {
			require.NoError(t, json.Unmarshal(vectors[field], &value))
		} else {
			var fields map[string]string
			require.NoError(t, json.Unmarshal(vectors[group], &fields))
			value = fields[field]
		}
		out, err := hex.DecodeString(value)
		require.NoError(t, err)
		return out
	}
}

// Exact independently reviewed R2 DATA vectors; no class, authority, action,
// receipt or transition is installed or executed by encoding these bytes.
func TestQualF2NetworkPlaneOwner201ExactVectors(t *testing.T) {
	_, v := f2NetworkPlaneVectors(t)
	store := qualRegistrationStore(t, 0)
	r := sp238Gate(t, store).codec
	root, journal := qualSP224State(t, store)
	c, err := newNetworkPlaneCodec(r, v("plane_enter_fail_safe", "network_domain"), 3)
	require.NoError(t, err)
	initial := v("", "initial_plane_frame_existing")
	require.Equal(t, v("", "initial_plane_commitment_data_only"), r.hasher.Compute(string(initial)))
	keys := map[string]bool{}
	for _, group := range []string{"plane_enter_fail_safe", "release_readiness", "plane_exit_normal"} {
		t.Run(group, func(t *testing.T) {
			envelope, raw := v(group, "gas_envelope"), v(group, "convergence_binding")
			a, b, err := c.verifyBinding(envelope, raw)
			require.NoError(t, err)
			require.Equal(t, v(group, "network_subject"), c.subject)
			require.Equal(t, v(group, "shard_set_frame"), c.set)
			require.Equal(t, v(group, "shard_set_commitment"), c.requiredSet)
			require.Equal(t, v(group, "gas_action_id"), a.id)
			require.Equal(t, v(group, "gas_payload_digest"), a.digest)
			require.Equal(t, v(group, "prior_control_commitment"), a.prior)
			require.Equal(t, v(group, "target_commitment"), a.target)
			require.Equal(t, v(group, "dependencies_commitment"), a.dependencies)
			require.Equal(t, raw, b.raw)
			encoded, err := c.binding(a)
			require.NoError(t, err)
			require.Equal(t, raw, encoded)
			progress, receipt, parent, err := c.phaseKeys(raw)
			require.NoError(t, err)
			require.Equal(t, v(group, "progress_key"), progress)
			identity := progress[len(convergencePrefix):]
			require.Equal(t, append([]byte(convergenceReceiptPrefix), r.hasher.Compute(string(identity))...), receipt)
			require.Equal(t, append([]byte(convergenceParentPrefix), r.hasher.Compute(string(identity))...), parent)
			for _, key := range [][]byte{progress, receipt, parent} {
				require.False(t, keys[string(key)])
				keys[string(key)] = true
			}
			pending, err := c.pending(raw)
			require.NoError(t, err)
			require.Equal(t, v(group, "progress_pending"), pending)
			p, err := c.decodeProgress(raw, pending)
			require.NoError(t, err)
			require.Equal(t, "PENDING", p.status)
			require.False(t, p.full())
			for i := 0; i < 3; i++ {
				id := binary.BigEndian.AppendUint32(nil, uint32(i))
				p.acks[i] = r.hasher.Compute(string(qualRecordFrame(raw, id, bytes.Repeat([]byte{byte(0x43 + i)}, 32))))
			}
			p.bitmap[0], p.status = 7, "COMPLETE"
			complete, err := c.progress(raw, p)
			require.NoError(t, err)
			require.Equal(t, v(group, "complete_progress_frame_data_only"), complete)
			decoded, err := c.decodeProgress(raw, complete)
			require.NoError(t, err)
			require.Equal(t, v(group, "complete_progress_commitment_data_only"), decoded.commitment)
			key, value, carrier, err := c.ack(raw, 1, bytes.Repeat([]byte{0x44}, 32))
			require.NoError(t, err)
			require.Equal(t, v(group, "ack_shard_1_key"), key)
			require.Equal(t, v(group, "ack_shard_1_value"), value)
			require.Equal(t, v(group, "ack_shard_1_carrier_data_only"), carrier)
			if group == "release_readiness" {
				parent, err := c.releaseParent(raw, complete, v("", "release_meta_receipt_opaque_fixture"))
				require.NoError(t, err)
				require.Equal(t, v("", "release_complete_parent_commitment_proposed"), parent)
				_, _, _, err = c.runtimeHead(envelope, raw)
				require.ErrorIs(t, err, errConvergence)
			} else {
				k, head, commitment, err := c.runtimeHead(envelope, raw)
				require.NoError(t, err)
				require.Equal(t, v(group, "runtime_plane_head_key_proposed"), k)
				require.Equal(t, v(group, "runtime_plane_head_frame_proposed"), head)
				require.Equal(t, v(group, "runtime_plane_head_commitment_proposed"), commitment)
				require.NoError(t, c.verifyRuntimeHead(envelope, raw, head))
			}
			// No network context may enter the old token decoder or runtime owner.
			_, err = decodeConvergenceBinding(r, raw)
			require.ErrorIs(t, err, errConvergence)
			require.NotContains(t, convergenceFamilies, a.family)
		})
	}
	current, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, current)
	require.Equal(t, journal, afterJournal)
}

func TestQualF2NetworkPlaneOwner201BoundedRefusals(t *testing.T) {
	_, v := f2NetworkPlaneVectors(t)
	r := sp238Gate(t, qualRegistrationStore(t, 0)).codec
	domain := v("plane_enter_fail_safe", "network_domain")
	for _, n := range []uint32{0, uint32(r.maxBytes/6) + 1} {
		_, err := newNetworkPlaneCodec(r, domain, n)
		require.ErrorIs(t, err, errConvergence)
	}
	_, err := newNetworkPlaneCodec(nil, domain, 3)
	require.ErrorIs(t, err, errConvergence)
	_, err = newNetworkPlaneCodec(r, nil, 3)
	require.ErrorIs(t, err, errConvergence)
	c, err := newNetworkPlaneCodec(r, domain, 3)
	require.NoError(t, err)
	group := "plane_enter_fail_safe"
	envelope, binding := v(group, "gas_envelope"), v(group, "convergence_binding")
	for _, changed := range []struct {
		index int
		value []byte
	}{
		{0, bytes.Repeat([]byte{7}, 32)}, {1, []byte("different network subject")}, {2, []byte("UNSELECTED")},
		{3, []byte("TOKEN-abcdef")}, {4, nil}, {5, nil}, {8, qualRecordFrame([]byte("NORMAL"), domain, domain, nil)}, {9, nil},
	} {
		f, e := r.unframe(envelope, 10)
		require.NoError(t, e)
		f[changed.index] = changed.value
		_, e = c.action(qualRecordFrame(f...))
		require.Error(t, e)
	}
	for _, changed := range []struct {
		index int
		value []byte
	}{
		{0, []byte(networkReleaseFamily)}, {1, make([]byte, 32)}, {3, []byte(networkReleasePhase)}, {4, nil},
		{5, make([]byte, 8)}, {8, nil}, {9, qualRecordFrame(binary.BigEndian.AppendUint32(nil, core.MetachainShardId))}, {10, nil}, {11, nil},
	} {
		f, e := r.unframe(binding, 12)
		require.NoError(t, e)
		f[changed.index] = changed.value
		bad := qualRecordFrame(f...)
		_, e = c.decodeBinding(bad)
		require.Error(t, e)
		_, e = c.pending(bad)
		require.Error(t, e)
	}
	// Structurally distinct family+phase with the same ID cannot match the
	// owning GAS envelope. Its separate keys never alias the plane keys.
	f, err := r.unframe(binding, 12)
	require.NoError(t, err)
	f[0], f[3] = []byte(networkReleaseFamily), []byte(networkReleasePhase)
	other := qualRecordFrame(f...)
	_, _, err = c.verifyBinding(envelope, other)
	require.ErrorIs(t, err, errConvergence)
	k1, r1, p1, err := c.phaseKeys(binding)
	require.NoError(t, err)
	k2, r2, p2, err := c.phaseKeys(other)
	require.NoError(t, err)
	require.NotEqual(t, k1, k2)
	require.NotEqual(t, r1, r2)
	require.NotEqual(t, p1, p2)
	_, _, _, err = c.ack(binding, 3, domain)
	require.ErrorIs(t, err, errConvergence)
	_, _, _, err = c.ack(binding, 0, nil)
	require.ErrorIs(t, err, errConvergence)
	_, err = c.progress(binding, nil)
	require.ErrorIs(t, err, errConvergence)
	p := &convergenceProgress{status: "COMPLETE", bitmap: []byte{0}, acks: make([][]byte, 3)}
	_, err = c.progress(binding, p)
	require.ErrorIs(t, err, errConvergence)
	_, err = c.decodeProgress(binding, nil)
	require.Error(t, err)
	_, err = c.binding(networkPlaneAction{})
	require.Error(t, err)
	_, _, _, err = c.phaseKeys(nil)
	require.Error(t, err)
	_, _, _, err = c.ack(nil, 0, domain)
	require.Error(t, err)
	_, err = c.decodeProgress(nil, nil)
	require.Error(t, err)
	_, _, err = c.verifyBinding(nil, binding)
	require.Error(t, err)
	_, err = c.payload(networkReleaseClass, nil)
	require.Error(t, err)
	_, err = c.payload(networkPlaneClass, qualRecordFrame([]byte("OTHER"), domain, domain, nil))
	require.Error(t, err)
	_, err = c.releaseParent(v("release_readiness", "convergence_binding"), v("release_readiness", "complete_progress_frame_data_only"), nil)
	require.Error(t, err)
	// Each native exact frame is bounded, including the complete progress.
	shallow := *r
	shallow.maxBytes = len(binding) - 1
	short, err := newNetworkPlaneCodec(&shallow, domain, 3)
	require.NoError(t, err)
	_, err = short.decodeBinding(binding)
	require.Error(t, err)
	// The GAS envelope and the convergence binding have different widths;
	// exercise each against its own exact one-byte-short fixture ceiling.
	shallow.maxBytes = len(envelope) - 1
	short, err = newNetworkPlaneCodec(&shallow, domain, 3)
	require.NoError(t, err)
	_, err = short.action(envelope)
	require.Error(t, err)
	_, err = c.releaseParent(binding, v(group, "progress_pending"), domain)
	require.ErrorIs(t, err, errConvergence)
	_, err = c.releaseParent(v("release_readiness", "convergence_binding"), v("release_readiness", "progress_pending"), domain)
	require.ErrorIs(t, err, errConvergence)
	require.ErrorIs(t, c.verifyRuntimeHead(envelope, binding, nil), errConvergence)
}

// Independent ordinary native serialization unavailability: the codec is
// detached DATA only and must refuse each failing native frame without
// mutation or a fabricated authorization. No successful authority participant.
func TestQualF2NetworkPlaneOwner201NativeFrameFailures(t *testing.T) {
	_, v := f2NetworkPlaneVectors(t)
	store := qualRegistrationStore(t, 0)
	r := sp238Gate(t, store).codec
	before, journal := qualSP224State(t, store)
	domain := v("plane_enter_fail_safe", "network_domain")
	envelope := v("plane_enter_fail_safe", "gas_envelope")
	binding := v("plane_enter_fail_safe", "convergence_binding")
	pending := v("plane_enter_fail_safe", "progress_pending")
	sentinel := errors.New("native serialization unavailable")
	fault := &f2CovMarshalFault{Marshalizer: r.marshaller, err: sentinel}
	local := *r
	local.marshaller = fault
	c, err := newNetworkPlaneCodec(&local, domain, 3)
	require.NoError(t, err)
	a, err := c.action(envelope)
	require.NoError(t, err)
	p, err := c.decodeProgress(binding, pending)
	require.NoError(t, err)
	for _, op := range []struct {
		name string
		call func() error
	}{
		{"constructor", func() error { _, e := newNetworkPlaneCodec(&local, domain, 3); return e }},
		{"gas", func() error { _, e := c.action(envelope); return e }},
		{"binding", func() error { _, e := c.binding(a); return e }},
		{"keys", func() error { _, _, _, e := c.phaseKeys(binding); return e }},
		{"encode-progress", func() error { _, e := c.progress(binding, p); return e }},
		{"decode-progress", func() error { _, e := c.decodeProgress(binding, pending); return e }},
		{"ack", func() error { _, _, _, e := c.ack(binding, 1, domain); return e }},
		{"head", func() error { _, _, _, e := c.runtimeHead(envelope, binding); return e }},
	} {
		t.Run(op.name, func(t *testing.T) {
			fault.calls, fault.failAt = 0, 0
			require.NoError(t, op.call())
			calls := fault.calls
			require.Positive(t, calls)
			for i := 1; i <= calls; i++ {
				fault.calls, fault.failAt = 0, i
				require.Error(t, op.call(), "native serialization %d/%d", i, calls)
			}
			fault.calls, fault.failAt = 0, 0
		})
	}
	// The existing deterministic zero-hash fixture must never turn into a
	// non-genesis GAS action ID. This is a negative pure-codec check only.
	zero := *r
	zero.hasher = &f2PlaneZeroActionHasher{Hasher: r.hasher}
	zeroCodec, err := newNetworkPlaneCodec(&zero, domain, 3)
	require.NoError(t, err)
	_, err = zeroCodec.action(envelope)
	require.ErrorIs(t, err, errConvergence)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

// Only the invalid all-zero GAS action identity is simulated, never a proof.
type f2PlaneZeroActionHasher struct{ hashing.Hasher }

func (h *f2PlaneZeroActionHasher) Compute(s string) []byte {
	if strings.HasPrefix(s, "DRWA/GAS/v1") {
		return make([]byte, h.Size())
	}
	return h.Hasher.Compute(s)
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

func r04TestMapping(t *testing.T, max int) *r04FieldMapping {
	t.Helper()
	m, err := newR04FieldMapping(&registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: max})
	require.NoError(t, err)
	return m
}

func r04TestDigest(s string) []byte {
	return blake2b.NewBlake2b().Compute("DETACHED R04 GEOMETRY " + s)
}

// Same opaque sizing fixtures as the signed, independently framed measurement.
// These are not public keys, appointments, purposes or installed rule IDs.
func r04TestDraft(t *testing.T, m *r04FieldMapping, l RootLineage) (r04VersionDraft, r04PolicyDraft, r04VersionDraft) {
	t.Helper()
	ids := []string{"m8-fixture-daa-set-01", "m8-fixture-ra-set-01", "m8-fixture-ng-set-01"}
	purposes := []string{"candidate_profile_safety_lineage_and_technical_root_succession", "technical_root_recovery_only_no_value_or_compliance_positive", "native_release_profile_activation_and_plane_governance"}
	ns, ts, classes := []int{4, 6, 6}, []uint64{3, 5, 4}, []byte{1, 2, 1}
	i := int(l) - 1
	marker := []byte("FIXTURE_UNSELECTED_RULE")
	v := r04VersionDraft{lineage: l, setID: []byte(ids[i]), version: 1, threshold: ts[i], purposes: [][]byte{[]byte(purposes[i])}}
	p := r04PolicyDraft{id: []byte(ids[i] + "-policy"), version: 1, lineage: l, purposes: v.purposes, independence: [][]byte{marker}, ceremonies: [][]byte{marker}, eligibility: marker, threshold: marker, cold: marker, consent: marker, adopter: marker}
	_, ref, err := m.policy(p)
	require.NoError(t, err)
	v.policyRef = ref
	for j := 0; j < ns[i]; j++ {
		id := make([]byte, 32)
		copy(id, []byte("DETACHED-OPAQUE-SLOT"))
		id[30], id[31] = byte(l), byte(j+1)
		v.members = append(v.members, r04Member{id, classes[i]})
	}
	old, err := m.version(v)
	require.NoError(t, err)
	next := v
	next.version = 2
	next.predecessor = &old.ref
	next.members = nil
	for _, mem := range v.members {
		id := bytes.Clone(mem.identity)
		id[29] = 1
		next.members = append(next.members, r04Member{id, mem.designation})
	}
	return v, p, next
}

func TestQualSP256R04NativeFieldMapping(t *testing.T) {
	m := r04TestMapping(t, 4096)
	for i, l := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		t.Run(fmt.Sprint(l), func(t *testing.T) {
			v, p, next := r04TestDraft(t, m, l)
			policy, ref, err := m.policy(p)
			require.NoError(t, err)
			require.Len(t, policy, []int{319, 316, 310}[i])
			require.Equal(t, blake2b.NewBlake2b().Compute(string(qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_POLICY_HASH/v1"), policy))), ref)
			old, err := m.version(v)
			require.NoError(t, err)
			target, err := m.version(next)
			require.NoError(t, err)
			require.Len(t, old.body, []int{357, 432, 426}[i])
			require.Len(t, target.body, []int{397, 472, 466}[i])
			for _, pair := range []struct {
				d r04VersionDraft
				f r04VersionFields
			}{{v, old}, {next, target}} {
				var members [][]byte
				for _, mem := range pair.d.members {
					members = append(members, qualRecordFrame(mem.identity, []byte{mem.designation}))
				}
				var pv, ph []byte
				if pair.d.predecessor != nil {
					pv = r04U64(pair.d.predecessor.version.Version)
					ph = pair.d.predecessor.version.Hash
				}
				want := qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), []byte{byte(l)}, v.setID, r04U64(pair.d.version), []byte("ED25519_M_OF_N"), r04U64(v.threshold), qualRecordFrame(members...), qualRecordFrame(v.purposes...), pv, ph, ref)
				require.Equal(t, want, pair.f.body)
				hash := blake2b.NewBlake2b().Compute(string(qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_VERSION_HASH/v1"), want)))
				require.Equal(t, hash, pair.f.ref.version.Hash)
				rr := qualRecordFrame([]byte{byte(l)}, v.setID, r04U64(pair.d.version), hash)
				require.Equal(t, append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@rootVersion@"), rr...), pair.f.versionKey)
				require.Equal(t, append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@rootVersionIdentity@"), qualRecordFrame([]byte{byte(l)}, v.setID, r04U64(pair.d.version))...), pair.f.identityKey)
				require.Equal(t, append([]byte(core.ProtectedKeyPrefix+"DRWA@m8@currentRootAuthority@"), byte(l)), pair.f.currentKey)
				require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_CURRENT/v1"), []byte{byte(l)}, v.setID, r04U64(pair.d.version), hash), pair.f.currentValue)
				require.NoError(t, m.checkRecord(pair.f.body, want, 11))
			}
			require.True(t, target.ref.successorOf(old.ref))
			require.False(t, old.ref.successorOf(target.ref))
			initial, err := m.initial(old.ref)
			require.NoError(t, err)
			require.Len(t, initial, []int{110, 109, 109}[i])
			_, err = m.initial(target.ref)
			require.Error(t, err)
			tr := r04TransitionFields{r04TestDigest("transition"), old.ref, target.ref}
			f, err := m.fence(tr, true)
			require.NoError(t, err)
			require.Len(t, f, []int{214, 212, 212}[i])
			clear, err := m.fence(tr, false)
			require.NoError(t, err)
			require.NotEqual(t, f, clear)
			x := r04TestDigest("opaque")
			lByte := []byte{byte(l)}
			oldRef := qualRecordFrame(lByte, v.setID, r04U64(1), old.ref.version.Hash)
			targetRef := qualRecordFrame(lByte, v.setID, r04U64(2), target.ref.version.Hash)
			require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_INITIAL/v1"), lByte, oldRef, []byte{0}), initial)
			require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_FENCE/v1"), lByte, tr.transition, oldRef, targetRef, []byte{1}), f)
			require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_FENCE/v1"), lByte, tr.transition, oldRef, targetRef, []byte{0}), clear)
			var sampleAck []byte
			for _, phase := range []string{"ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK"} {
				for shard := uint32(0); shard < 3; shard++ {
					a, err := m.ack(tr, r04AckFields{phase, x, x, x, x, x, shard})
					require.NoError(t, err)
					require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_ACK/v1"), lByte, tr.transition, []byte(phase), x, oldRef, targetRef, x, x, x, binary.BigEndian.AppendUint32(nil, shard), x), a)
					if phase == "ROOT_TARGET_READY_ACK" {
						sampleAck = a
						require.Len(t, a, []int{408, 406, 406}[i])
					}
				}
			}
			term, err := m.terminal(tr, x, x, x, x)
			require.NoError(t, err)
			require.Len(t, term, []int{350, 348, 348}[i])
			require.Equal(t, qualRecordFrame([]byte("DRWA/TECHNICAL_ROOT_TERMINAL/v1"), lByte, tr.transition, oldRef, targetRef, x, x, x, x), term)
			require.Error(t, m.checkRecord(f, clear, 6))
			require.Error(t, m.checkRecord(nil, f, 6))

			// Each measured sample's exact native byte budget is sufficient;
			// no measured sample becomes a production cap.
			for _, r := range []r04RecordWork{{old.versionKey, old.body}, {target.versionKey, target.body}, {target.identityKey, target.ref.version.Hash}, {target.currentKey, target.currentValue},
				{bytes.Repeat([]byte("z"), 36), policy}, {bytes.Repeat([]byte("z"), 32), initial}, {bytes.Repeat([]byte("z"), 30), f}, {bytes.Repeat([]byte("z"), 28), sampleAck}, {bytes.Repeat([]byte("z"), 33), term}} {
				b := r04WorkBounds{uint64(len(r.value)), uint64(len(r.key)), 1, uint64(len(r.key) + len(r.value)), 1, 1}
				_, err := r04Preflight(b, 0, []r04RecordWork{r}, nil)
				require.NoError(t, err)
				b.recordBytes--
				_, err = r04Preflight(b, 0, []r04RecordWork{r}, nil)
				require.Error(t, err)
				b.recordBytes++
				b.retainedBytes--
				_, err = r04Preflight(b, 0, []r04RecordWork{r}, nil)
				require.Error(t, err)
			}
		})
	}
}

func TestQualSP256R04FieldRefusal(t *testing.T) {
	m := r04TestMapping(t, 4096)
	_, err := newR04FieldMapping(nil)
	require.Error(t, err)
	_, _, _, err = r04Geometry(0)
	require.Error(t, err)
	v, p, next := r04TestDraft(t, m, RootRecoveryAuthority)
	for _, mut := range []func(*r04VersionDraft){
		func(d *r04VersionDraft) { d.setID = nil },
		func(d *r04VersionDraft) { d.version = 2 },
		func(d *r04VersionDraft) { d.threshold-- },
		func(d *r04VersionDraft) {
			d.members = append([]r04Member(nil), d.members...)
			d.members[0].designation = 1
		},
		func(d *r04VersionDraft) { d.purposes = nil },
	} {
		d := v
		mut(&d)
		_, err = m.version(d)
		require.Error(t, err)
	}
	wrong := next
	wrong.version++
	_, err = m.version(wrong)
	require.Error(t, err)
	_, err = m.orderedList([][]byte{[]byte("b"), []byte("a")})
	require.Error(t, err)
	_, err = m.reference(r04Reference{})
	require.Error(t, err)
	_, err = m.initial(r04Reference{version: RootAuthorityVersion{Version: 1}})
	require.Error(t, err)
	for _, mut := range []func(*r04PolicyDraft){
		func(d *r04PolicyDraft) { d.id = nil },
		func(d *r04PolicyDraft) { d.purposes = nil },
		func(d *r04PolicyDraft) { d.independence = nil },
		func(d *r04PolicyDraft) { d.ceremonies = nil },
	} {
		d := p
		mut(&d)
		_, _, err = m.policy(d)
		require.Error(t, err)
	}
	tiny := r04TestMapping(t, 10)
	_, err = tiny.roster(v)
	require.Error(t, err)
	_, err = m.fence(r04TransitionFields{}, true)
	require.Error(t, err)
	old, err := m.version(v)
	require.NoError(t, err)
	target, err := m.version(next)
	require.NoError(t, err)
	tr := r04TransitionFields{r04TestDigest("t"), old.ref, target.ref}
	_, _, err = tiny.transition(tr)
	require.Error(t, err)
	_, err = m.ack(tr, r04AckFields{})
	require.Error(t, err)
	_, err = m.ack(tr, r04AckFields{phase: "ROOT_FENCE_ACK", shard: 3})
	require.Error(t, err)
	x := r04TestDigest("fixture")
	_, err = m.ack(r04TransitionFields{}, r04AckFields{"ROOT_FENCE_ACK", x, x, x, x, x, 0})
	require.Error(t, err)
	_, err = m.terminal(tr, nil, x, x, x)
	require.Error(t, err)
	_, err = m.terminal(r04TransitionFields{}, x, x, x, x)
	require.Error(t, err)
	// Independent exact sample body/hash-frame bounds.
	for _, limit := range []int{240, 430, 450} {
		small := r04TestMapping(t, limit)
		_, _ = small.version(v)
		_, _, _ = small.policy(p)
	}
}

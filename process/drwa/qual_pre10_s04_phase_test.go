package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// This is a structural phase-binding qualification, not an admitted G3
// instance, a finalized D01 transition, or an authenticated S02 supplier.
func TestQualPre10S04EnrollmentApplicationPhase(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cda, fca := w.enrollment(t)
	assessment := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, assessment)
	require.NoError(t, err)
	key, raw, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, assessment,
		qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest))
	require.NoError(t, err)
	hash := w.c.hasher.Compute
	ref := func(s string) LocalDependencyReference {
		return LocalDependencyReference{Kind: []byte("structural test label"), ID: []byte(s), Version: []byte{1}, Hash: hash(s)}
	}
	makeContext := func(origin []byte) (*d01EnrollmentReplicaCoordinates, *d01EnrollmentDependencyManifest) {
		encoded, e := (&pendingFinalRecords{codec: w.c}).encode(pendingFinalCandidate{key: key, body: raw, origin: origin})
		require.NoError(t, e)
		x := &d01EnrollmentReplicaCoordinates{
			scope: bytes.Clone(body.scope), key: bytes.Clone(key), original: bytes.Clone(origin),
			finalizedAt: hash("labelled promotion result"), envelope: encoded, target: hash(string(encoded)),
			shards: []uint32{0, 1}, requiredSet: hash(string(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}))),
			authorities: [2]LocalDependencyReference{programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca)},
		}
		m := &d01EnrollmentDependencyManifest{
			scope: x.scope, key: x.key, original: x.original, target: x.target, requiredSet: x.requiredSet,
			assessment:     []LocalDependencyReference{ref("assessment")},
			interpretation: D01EnrollmentInterpretationReferences{Profile: ref("profile"), Schema: ref("schema"), Gas: ref("gas")},
		}
		return x, m
	}
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func() {
		after, pos := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, pos)
	}
	original := hash("labelled original execution")
	x, m := makeContext(original)
	expectedDep, err := LocalDependencyCommitment(w.c.hasher, []LocalDependencyReference{
		programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca),
		ref("assessment"), ref("profile"), ref("schema"), ref("gas"),
	})
	require.NoError(t, err)
	control := func() *d01EnrollmentApplicationPhase {
		phase, e := w.producer.enrollmentApplicationPhase(x, m)
		require.NoError(t, e)
		require.Equal(t, body.scope, phase.scope)
		require.Equal(t, key, phase.recordKey)
		require.Equal(t, original, phase.original)
		require.Equal(t, hash(string(x.envelope)), phase.target)
		require.Equal(t, hash(string(raw)), phase.enrollmentHash)
		require.NotEqual(t, phase.target, phase.enrollmentHash)
		require.Equal(t, expectedDep, phase.dependencies)
		require.Equal(t, x.requiredSet, phase.requiredSet)
		require.Equal(t, []uint32{0, 1}, phase.requiredShards)
		unchanged()
		return phase
	}
	accepted := control()
	require.Equal(t, accepted, control())
	// Distinct original execution with the same logical enrollment is a
	// distinct identity candidate, not a replay of the earlier phase.
	other, otherManifest := makeContext(hash("labelled competing execution"))
	distinct, err := w.producer.enrollmentApplicationPhase(other, otherManifest)
	require.NoError(t, err)
	require.Equal(t, accepted.scope, distinct.scope)
	require.Equal(t, accepted.recordKey, distinct.recordKey)
	require.NotEqual(t, accepted.original, distinct.original)
	require.NotEqual(t, accepted.target, distinct.target)
	require.Equal(t, accepted.enrollmentHash, distinct.enrollmentHash)
	unchanged()

	for _, tc := range []struct {
		name   string
		change func(*d01EnrollmentReplicaCoordinates, *d01EnrollmentDependencyManifest)
	}{
		{"scope", func(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) {
			x.scope = []byte("foreign scope")
			m.scope = x.scope
		}},
		{"logical-key", func(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) {
			x.key = w.producer.enrollmentKey([]byte("foreign scope"))
			m.key = x.key
		}},
		{"original", func(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) {
			x.original = hash("other original")
			m.original = x.original
		}},
		{"target", func(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) {
			x.target = hash("other target")
			m.target = x.target
		}},
		{"envelope", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) { x.envelope = nil }},
		{"promotion-identity", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) { x.finalizedAt = nil }},
		{"empty-roster", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) { x.shards = nil }},
		{"missing-shard", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) { x.shards = []uint32{0} }},
		{"foreign-shard", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) {
			x.shards = []uint32{0, 2}
		}},
		{"duplicate-shard", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) {
			x.shards = []uint32{0, 0}
		}},
		{"roster-digest", func(x *d01EnrollmentReplicaCoordinates, m *d01EnrollmentDependencyManifest) {
			x.requiredSet = hash("other roster")
			m.requiredSet = x.requiredSet
		}},
		{"authority", func(x *d01EnrollmentReplicaCoordinates, _ *d01EnrollmentDependencyManifest) {
			x.authorities[0].Hash = hash("other authority")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad, manifest := *x, *m
			tc.change(&bad, &manifest)
			got, e := w.producer.enrollmentApplicationPhase(&bad, &manifest)
			require.ErrorIs(t, e, errD01Enrollment)
			require.Nil(t, got)
			unchanged()
			control()
		})
	}
	for _, missing := range []*d01EnrollmentDependencyManifest{nil, {scope: x.scope, key: x.key, original: x.original, target: x.target, requiredSet: x.requiredSet}} {
		got, e := w.producer.enrollmentApplicationPhase(x, missing)
		require.ErrorIs(t, e, errCurrentLocalDependency)
		require.Nil(t, got)
		unchanged()
		control()
	}
	got, err := w.producer.enrollmentApplicationPhase(nil, m)
	require.ErrorIs(t, err, errD01Enrollment)
	require.Nil(t, got)
	unchanged()
	control()
	// Returned observations own their bytes. Mutating one observation must
	// not change the source coordinates or a fresh accepted result.
	accepted.scope[0] ^= 1
	accepted.recordKey[0] ^= 1
	accepted.original[0] ^= 1
	accepted.target[0] ^= 1
	accepted.enrollmentHash[0] ^= 1
	accepted.dependencies[0] ^= 1
	accepted.requiredSet[0] ^= 1
	accepted.requiredShards[0] = 42
	control()
}

package drwa

import (
	"bytes"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP256R04GASReadOnly(t *testing.T) {
	m := r04TestMapping(t, 4096)
	v, _, next := r04TestDraft(t, m, RootDrwaAuthAdmin)
	old, err := m.version(v)
	require.NoError(t, err)
	target, err := m.version(next)
	require.NoError(t, err)
	f := qualGovernedActionNew(t)
	class := []byte("detached-class")
	payload, bindings := []byte("opaque-payload"), []byte("opaque-bindings")
	f.g.subjects = map[string]governedClassSubject{string(class): {kind: governedSubjectRoot}}
	subject, err := f.g.governedSubject(governedSubjectRoot, v.setID)
	require.NoError(t, err)
	key, err := f.g.key("nonce", f.g.domain, subject, class)
	require.NoError(t, err)
	read := func(ref r04Reference) (r04GASFields, error) {
		return mapR04GAS(f.g, ref, class, payload, bindings, 100, 105, 120)
	}
	_, err = read(old.ref)
	require.Error(t, err) // no implicit zero
	for _, raw := range [][]byte{{1}, r04U64(math.MaxUint64), r04U64(0), r04U64(23)} {
		qualRecordPut(t, f.s, key, raw)
		journal := f.s.JournalLen()
		a, err := read(old.ref)
		if len(raw) != 8 || bytes.Equal(raw, r04U64(math.MaxUint64)) {
			requireR57Deterministic(t, err, ErrRootEffectivity)
			continue
		}
		require.NoError(t, err)
		// Round 57: every read of this node's state keeps its class.
		qualR57EveryPositionNodeLocal(t, f.s, func() error { _, e := read(old.ref); return e }, "R04 GAS map")
		b, err := read(target.ref)
		require.NoError(t, err)
		require.Equal(t, a, b)
		require.Equal(t, key, a.counterKey)
		require.Equal(t, qualRecordFrame(f.g.domain, subject, class, nil, r04U64(a.nonce), r04U64(100), r04U64(105), r04U64(120), payload, bindings), a.envelope)
		require.Equal(t, raw, r04U64(a.nonce))
		stored, err := f.g.read(key)
		require.NoError(t, err)
		require.Equal(t, raw, stored)
		require.Equal(t, journal, f.s.JournalLen())
	}
	_, err = mapR04GAS(nil, old.ref, class, payload, bindings, 100, 105, 120)
	require.Error(t, err)
	_, err = mapR04GAS(f.g, old.ref, []byte("unknown"), payload, bindings, 100, 105, 120)
	require.Error(t, err)
	_, err = mapR04GAS(f.g, old.ref, class, nil, bindings, 100, 105, 120)
	require.Error(t, err)
	_, err = mapR04GAS(f.g, old.ref, class, payload, bindings, 100, 99, 120)
	require.Error(t, err)
	// The framing budget cannot be silently extended.
	for _, n := range []int{1, len(subject) + 2} {
		saved := f.g.codec.maxBytes
		f.g.codec.maxBytes = n
		_, err = read(old.ref)
		require.Error(t, err)
		f.g.codec.maxBytes = saved
	}
}

func r04TestRoster(t *testing.T, m *r04FieldMapping, v r04VersionDraft) r04RosterObservation {
	t.Helper()
	fields, err := m.version(v)
	require.NoError(t, err)
	o := r04RosterObservation{ref: fields.ref}
	for i, mem := range v.members {
		o.enrolled = append(o.enrolled, r04EnrolledMember{mem.identity, []byte(fmt.Sprintf("detached-controller-%d-%d-%d", v.lineage, v.version, i)), v.lineage == RootRecoveryAuthority})
		if uint64(i) < v.threshold {
			o.verifiedSigners = append(o.verifiedSigners, mem.identity)
		}
	}
	return o
}

func TestQualSP256R04ColdThreshold(t *testing.T) {
	m := r04TestMapping(t, 4096)
	for _, l := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		v, _, next := r04TestDraft(t, m, l)
		for _, d := range []r04VersionDraft{v, next} {
			require.NoError(t, m.checkThreshold(d, r04TestRoster(t, m, d)))
		}
		old, target := r04TestRoster(t, m, v), r04TestRoster(t, m, next)
		require.NoError(t, m.checkSuccessionRosters(v, next, old, target))
		require.Error(t, m.checkSuccessionRosters(v, next, target, old))
		target.enrolled[0].controller = old.enrolled[0].controller
		require.Error(t, m.checkSuccessionRosters(v, next, old, target))

	}
	v, _, _ := r04TestDraft(t, m, RootRecoveryAuthority)
	for _, mut := range []func(*r04RosterObservation){
		func(o *r04RosterObservation) { o.ref = r04Reference{} },
		func(o *r04RosterObservation) { o.verifiedSigners = o.verifiedSigners[:4] },
		func(o *r04RosterObservation) { o.enrolled[0].coldEligible = false },
		func(o *r04RosterObservation) { o.enrolled[0].controller = nil },
		func(o *r04RosterObservation) { o.verifiedSigners = nil },
		func(o *r04RosterObservation) { o.verifiedSigners[0] = nil },
	} {
		o := r04TestRoster(t, m, v)
		mut(&o)
		require.Error(t, m.checkThreshold(v, o))
	}
}

type r04TestM39Reader struct {
	facts r04M39Observation
	err   error
}

func (r r04TestM39Reader) ReadVerifiedR04M39(r04M39Subject) (r04M39Observation, error) {
	return r.facts, r.err
}

func (r r04TestM39Reader) VerifyR04Release(s r04M39Subject) error {
	if !bytes.Equal(s.release, r.facts.subject.release) {
		return ErrRootEffectivity
	}
	return nil
}
func (r r04TestM39Reader) VerifyR04Adoption(s r04M39Subject) error {
	if !bytes.Equal(s.adoption, r.facts.subject.adoption) {
		return ErrRootEffectivity
	}
	return nil
}
func (r r04TestM39Reader) VerifyR04Activation(s r04M39Subject) error {
	if !bytes.Equal(s.activation, r.facts.subject.activation) {
		return ErrRootEffectivity
	}
	return nil
}
func (r r04TestM39Reader) IsInterfaceNil() bool { return false }
func TestQualSP256R04M39Method(t *testing.T) {
	m := r04TestMapping(t, 4096)
	old, _, next := r04TestDraft(t, m, RootNetworkGovernance)
	current := r04TestRoster(t, m, old)
	target := r04TestRoster(t, m, next)
	s := r04M39Subject{domain: r04TestDigest("domain"), transition: r04TestDigest("transition"), release: r04TestDigest("release"), adoption: r04TestDigest("adoption"), activation: r04TestDigest("activation"), validatorSet: r04TestDigest("validator set"), adoptionCriterion: r04TestDigest("criterion"), old: current.ref, target: target.ref}
	facts := func() r04M39Observation {
		return r04M39Observation{s, true, r04EnrolledMember{[]byte("detached-reviewer"), []byte("detached-review-control"), false}, r04EnrolledMember{[]byte("detached-adopter"), []byte("detached-adopter-control"), false}, r04TestRoster(t, m, old), r04TestRoster(t, m, next)}
	}
	require.NoError(t, m.verifyM39Method(r04TestM39Reader{facts(), nil}, s, old, next))
	require.Error(t, m.verifyM39Method(nil, s, old, next))
	require.Error(t, m.verifyM39Method(r04TestM39Reader{facts(), ErrRootEffectivity}, s, old, next))
	for _, mut := range []func(*r04M39Observation){
		func(o *r04M39Observation) { o.healthyCurrent = false },
		func(o *r04M39Observation) { o.subject.release = nil },
		func(o *r04M39Observation) { o.subject.adoption = nil },
		func(o *r04M39Observation) { o.subject.activation = nil },
		func(o *r04M39Observation) { o.subject.validatorSet = nil },
		func(o *r04M39Observation) { o.subject.adoptionCriterion = nil },
		func(o *r04M39Observation) { o.subject.activationEpoch++ },
		func(o *r04M39Observation) { o.currentConsent.verifiedSigners = nil },
		func(o *r04M39Observation) { o.successorPossession.verifiedSigners = nil },
		func(o *r04M39Observation) { o.releaseReviewer = o.adopter },
		func(o *r04M39Observation) { o.adopter.controller = nil },
	} {
		o := facts()
		mut(&o)
		require.Error(t, m.verifyM39Method(r04TestM39Reader{o, nil}, s, old, next))
	}
}

func TestQualSP256R04PreflightAndHeldAdmission(t *testing.T) {
	r := r04RecordWork{[]byte("key"), []byte("value")}
	records := []r04RecordWork{r}
	proofs := [][]byte{[]byte("opaque")}
	b := r04WorkBounds{5, 3, 1, 11, 6, 1}
	w, err := r04Preflight(b, 3, records, proofs)
	require.NoError(t, err)
	require.Equal(t, r04Work{11, 6}, w)
	for _, mut := range []func(*r04WorkBounds){
		func(b *r04WorkBounds) { b.recordBytes = 4 },
		func(b *r04WorkBounds) { b.keyBytes = 2 },
		func(b *r04WorkBounds) { b.retainedBytes = 5 },
		func(b *r04WorkBounds) { b.proofBytes = 5 },
		func(b *r04WorkBounds) { b.records = 0 },
		func(b *r04WorkBounds) { b.proofCount = 0 },
	} {
		small := b
		mut(&small)
		_, err = r04Preflight(small, 3, records, proofs)
		require.Error(t, err)
	}
	_, err = r04Preflight(b, math.MaxUint64, records, proofs)
	require.Error(t, err)
	_, err = r04Preflight(b, 0, nil, proofs)
	require.Error(t, err)
	_, err = r04Preflight(b, 0, records, [][]byte{nil})
	require.Error(t, err)
	for _, l := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		for _, mode := range []RootSuccessionMode{RootNormalRotation, RootRecoveryRotation, RootConstitutionalSuccession} {
			require.ErrorIs(t, r04ActualAdmission(l, mode), errR04AdmissionHeld)
		}
	}
}

type r04TestInitialReader struct {
	calls []string
	fail  string
}

func (r *r04TestInitialReader) ReadOriginalGenesisProvenance(r04Reference, []byte) error {
	r.calls = append(r.calls, "genesis")
	if r.fail == "genesis" {
		return ErrRootEffectivity
	}
	return nil
}
func (r *r04TestInitialReader) ReadPostGenesisPossession(r04Reference, []byte, []byte) error {
	r.calls = append(r.calls, "post-genesis")
	if r.fail == "post-genesis" {
		return ErrRootEffectivity
	}
	return nil
}
func (r *r04TestInitialReader) IsInterfaceNil() bool { return r == nil }
func TestQualSP256R04InitialChronologyAndSchedule(t *testing.T) {
	m := r04TestMapping(t, 4096)
	v, _, next := r04TestDraft(t, m, RootDrwaAuthAdmin)
	old, err := m.version(v)
	require.NoError(t, err)
	target, err := m.version(next)
	require.NoError(t, err)
	release, domain := r04TestDigest("release"), r04TestDigest("domain")
	require.Error(t, verifyR04InitialMethod(nil, old.ref, release, domain))
	reader := &r04TestInitialReader{}
	require.Error(t, verifyR04InitialMethod(reader, target.ref, release, domain))
	require.Empty(t, reader.calls)
	reader.fail = "genesis"
	require.Error(t, verifyR04InitialMethod(reader, old.ref, release, domain))
	require.Equal(t, []string{"genesis"}, reader.calls)
	reader.calls = nil
	reader.fail = "post-genesis"
	require.Error(t, verifyR04InitialMethod(reader, old.ref, release, domain))
	require.Equal(t, []string{"genesis", "post-genesis"}, reader.calls)
	reader.calls = nil
	reader.fail = ""
	require.NoError(t, verifyR04InitialMethod(reader, old.ref, release, domain))
	require.Equal(t, []string{"genesis", "post-genesis"}, reader.calls)
	f := qualGovernedActionNew(t)
	_, err = r04ScheduleMethod(f.x, 0, 20, 105, 120)
	require.Error(t, err)
	_, err = r04ScheduleMethod(f.x, 5, 0, 105, 120)
	require.Error(t, err)
	_, err = r04ScheduleMethod(f.x, 5, 20, 104, 120)
	require.Error(t, err)
	_, err = r04ScheduleMethod(f.x, 5, 20, 105, 120)
	require.NoError(t, err)
}

func TestQualSP256R04RetentionBudget(t *testing.T) {
	// Detached sizing geometry: two bodies, one transition, 12 credits.
	max := r04RetentionCounts{2, 1, 12}
	old := r04RetentionCounts{1, 0, 0}
	add := r04RetentionCounts{1, 1, 12}
	require.NoError(t, r04RetentionPreflight(max, old, add))
	for _, short := range []r04RetentionCounts{{1, 1, 12}, {2, 0, 12}, {2, 1, 11}} {
		require.Error(t, r04RetentionPreflight(short, old, add))
	}
	require.Error(t, r04RetentionPreflight(max, r04RetentionCounts{math.MaxUint64, 0, 0}, add))
}

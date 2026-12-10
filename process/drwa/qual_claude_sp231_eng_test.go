package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// SP2-31 ENG packages 31.1-E and 31.2.H-E (F04: Plan L496; Part A F.2 L11037,
// IA-12 L11115; entries 21/50, 102, 133.4, 255 V01–V03, 260). Expected
// outcomes: evidence/f_lanes/claude-sp231-eng-20261209/EXPECTATIONS.md (E1–E7),
// written before these tests ran.
//
// The world is qualSP231New: real scoped admission records, the real
// REGISTER_TOKEN_ADMISSION purpose head over a B9 authority body, and the real
// registration owner bound to the records. The coapproval set, the history
// owner and the rotation below are SYNTHETIC qualification fixtures: no
// appointment, currentization or canonical history is supplied or implied.

// qualClaudeSP231EngCoapproval is the native adapter with only its coapproval
// read replaced by a SYNTHETIC assessed set (31.2.H-APPT is not supplied).
type qualClaudeSP231EngCoapproval struct {
	*scopedReadmissionNativeOwner
	co scopedAuthoritySet
}

func (a *qualClaudeSP231EngCoapproval) IsInterfaceNil() bool { return a == nil }
func (a *qualClaudeSP231EngCoapproval) ReadCompetentReadmissionCoapproval(*HeaderTimeContext, []byte, []byte) (scopedAuthoritySet, error) {
	return a.co, nil
}

type qualClaudeSP231Eng struct {
	t       *testing.T
	w       *qualSP231World
	context *HeaderTimeContext
	native  *scopedReadmissionNativeOwner
	auth    *qualClaudeSP231EngCoapproval
	history *qualSP231History
	co      w03SignatureFixture
	// admission is the installed admission set as the fixture states it,
	// independently of the product decoder; keys are its roster's keys.
	admission scopedAuthoritySet
	keys      []stded.PrivateKey
	current   []byte
	d         scopedReadmissionDecision
	limits    certificateLimits
}

func qualClaudeSP231EngNew(t *testing.T, withdrawLegacy bool) *qualClaudeSP231Eng {
	t.Helper()
	w := qualSP231New(t, 200, true)
	if withdrawLegacy {
		w.withdrawn()
	}
	_, ctx, keys := qualR3Fixture(t, 200)
	context, err := w.f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(w.records.codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	native, err := newScopedReadmissionNativeOwner(w.records, bodies, w.owner, w.d.program, w.role)
	require.NoError(t, err)
	co := w03SignatureProof(t, 5, 3, []uint64{0, 1, 2})
	coSet := scopedAuthoritySet{id: []byte("SYNTHETIC assessed READMISSION coapproval"), version: 1, threshold: 3, members: co.members,
		hash: blake2b.NewBlake2b().Compute(string(qualRecordFrame(co.members...)))}
	e := &qualClaudeSP231Eng{t: t, w: w, context: context, native: native, auth: &qualClaudeSP231EngCoapproval{native, coSet}, co: co,
		admission: scopedAuthoritySet{id: bytes.Clone(ctx.admission.setID), hash: bytes.Clone(ctx.admission.bodyHash),
			version: binary.BigEndian.Uint64(ctx.admission.version), threshold: 3, members: ctx.admission.members},
		keys: keys["REGISTER_TOKEN_ADMISSION"], current: bytes.Clone(w.outer), limits: certificateLimits{members: 10, bytes: 4096, lifetime: 100}}
	e.history = &qualSP231History{context: context, scope: w.scope, issuer: w.d.issuer,
		head: scopedReadmissionHead{id: w.decisionID(w.d), withdrawn: true}, legacy: true}
	e.d = scopedReadmissionDecision{owner: bytes.Clone(w.owner), program: bytes.Clone(w.d.program), issuer: bytes.Clone(w.d.issuer),
		authority: bytes.Clone(w.outer), commitment: []byte("SYNTHETIC fresh adjudication"), predecessor: w.decisionID(w.d),
		generation: 1, ordinal: 1, validUntil: 200}
	return e
}

func (e *qualClaudeSP231Eng) body(d scopedReadmissionDecision) []byte {
	return qualRecordFrame([]byte("SCOPED_ADMISSION_V1"), e.w.scope, d.issuer, qualSP227Number(d.generation), qualSP227Number(d.ordinal),
		d.predecessor, d.commitment, d.authority, qualSP227Number(uint64(d.validUntil)))
}

func (e *qualClaudeSP231Eng) id(d scopedReadmissionDecision) []byte {
	return qualSP231Hash("VERSIONED_DECISION_V1", e.w.scope, d.issuer, qualSP227Number(d.generation), qualSP227Number(d.ordinal))
}

// raw is the certificate body the records must reconstruct, written here from
// verifyReadmissionProof's selected fields; window [0, 50] around time 1.
func (e *qualClaudeSP231Eng) raw(d scopedReadmissionDecision, purpose, kind string, set scopedAuthoritySet, payload []byte) []byte {
	return qualRecordFrame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), []byte("n"), []byte("DRWA/SCOPED_READMISSION/experimental1"),
		qualSP227Number(1), []byte(purpose), e.w.scope, qualRecordFrame(d.issuer), []byte(kind), payload, set.id, qualSP227Number(set.version),
		set.hash, qualSP227Number(set.predecessorVersion), set.predecessor, qualSP227Number(0), qualSP227Number(50), nil)
}

// signed signs raw with the given ed25519 roster keys, members 0, 1 and 4.
func qualClaudeSP231EngSigned(raw []byte, keys []stded.PrivateKey) scopedReadmissionProof {
	digest := blake2b.NewBlake2b().Compute(string(raw))
	p := scopedReadmissionProof{raw: raw}
	for _, i := range []uint64{0, 1, 4} {
		p.indices, p.signatures = append(p.indices, i), append(p.signatures, stded.Sign(keys[i], digest))
	}
	return p
}

func (e *qualClaudeSP231Eng) admissionProof(d scopedReadmissionDecision, purpose string, set scopedAuthoritySet, keys []stded.PrivateKey) scopedReadmissionProof {
	return qualClaudeSP231EngSigned(e.raw(d, purpose, "admission", set, qualSP231Hash(purpose, e.body(d))), keys)
}

func (e *qualClaudeSP231Eng) coapproval(d scopedReadmissionDecision, purpose string) scopedReadmissionProof {
	raw := e.raw(d, purpose, "coapproval", e.auth.co, qualSP231Hash(purpose, e.body(d)))
	keys := e.co
	keys.digest = blake2b.NewBlake2b().Compute(string(raw))
	keys.sign(e.t)
	return scopedReadmissionProof{raw: raw, indices: keys.indices, signatures: keys.signatures}
}

func (e *qualClaudeSP231Eng) evidence(d scopedReadmissionDecision) scopedReadmissionEvidence {
	return scopedReadmissionEvidence{admission: e.admissionProof(d, "READMISSION", e.admission, e.keys), coapproval: e.coapproval(d, "READMISSION")}
}

func (e *qualClaudeSP231Eng) withdrawal(d scopedReadmissionDecision, set scopedAuthoritySet, keys []stded.PrivateKey, current []byte) scopedReadmissionProof {
	return qualClaudeSP231EngSigned(e.raw(d, "WITHDRAW", "withdrawal", set, qualSP231Hash("WITHDRAW", e.body(d), current)), keys)
}

func (e *qualClaudeSP231Eng) readmit(d scopedReadmissionDecision, history scopedReadmissionHistory, authorities scopedReadmissionAuthorities,
	evidence scopedReadmissionEvidence, apply bool) error {
	write, err := e.w.records.prepareReadmission(e.context, d.issuer, d, history, authorities, evidence, e.limits, apply)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(e.w.f.boundary, e.w.records.timeSource, e.context, write)
}

func (e *qualClaudeSP231Eng) withdraw(d scopedReadmissionDecision, proof scopedReadmissionProof, apply bool) error {
	write, err := e.w.records.prepareReadmissionWithdrawal(e.context, d, e.auth, proof, e.limits, apply)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(e.w.f.boundary, e.w.records.timeSource, e.context, write)
}

// deny asserts the exact error and that root and journal are unchanged.
func (e *qualClaudeSP231Eng) deny(want error, fn func() error) {
	e.t.Helper()
	root, journal := e.w.state()
	require.ErrorIs(e.t, fn(), want)
	after, afterJournal := e.w.state()
	require.Equal(e.t, root, after, "a refusal leaves the root as it was")
	require.Equal(e.t, journal, afterJournal, "a refusal leaves the journal as it was")
}

// assertRefusalState compares the immediate observations around a direct refusal.
func (e *qualClaudeSP231Eng) assertRefusalState(root []byte, journal int) {
	e.t.Helper()
	after, afterJournal := e.w.state()
	require.Equal(e.t, root, after, "a refusal leaves the root as it was")
	require.Equal(e.t, journal, afterJournal, "a refusal leaves the journal as it was")
}

// legacyRefused: the withdrawn legacy decision backs no covered registration.
func (e *qualClaudeSP231Eng) legacyRefused() {
	e.t.Helper()
	created := 0
	e.deny(errScopedAdmission, func() error { return e.w.register(&created) })
	require.Zero(e.t, created, "the native creation never ran")
	require.Equal(e.t, admissionDecisionWithdrawn, e.w.status(e.w.d))
}

func (e *qualClaudeSP231Eng) successor(d scopedReadmissionDecision, commitment string) scopedReadmissionDecision {
	next := d
	next.generation++
	next.ordinal = 1
	next.predecessor = e.id(d)
	next.commitment = []byte(commitment)
	return next
}

// E1.
func TestQualClaudeSP231EngNativeOwnerConstructionAndExactScope(t *testing.T) {
	e := qualClaudeSP231EngNew(t, true)
	w := e.w
	bodies := e.native.bodies
	other, err := newAuthorityBodyCodec(&registrationRecords{marshaller: w.records.codec.marshaller, hasher: w.records.codec.hasher, maxBytes: 4096},
		authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	for label, build := range map[string]func() (*scopedReadmissionNativeOwner, error){
		"no records": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(nil, bodies, w.owner, w.d.program, w.role)
		},
		"records w/o codec": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(&scopedAdmissionRecords{}, bodies, w.owner, w.d.program, w.role)
		},
		"records and body codec both without a codec": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(&scopedAdmissionRecords{}, &authorityBodyCodec{}, w.owner, w.d.program, w.role)
		},
		"no body codec": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(w.records, nil, w.owner, w.d.program, w.role)
		},
		"another body codec": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(w.records, other, w.owner, w.d.program, w.role)
		},
		"no admission role": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(w.records, bodies, w.owner, w.d.program, nil)
		},
		"short owner": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(w.records, bodies, w.owner[:31], w.d.program, w.role)
		},
		"no programme": func() (*scopedReadmissionNativeOwner, error) {
			return newScopedReadmissionNativeOwner(w.records, bodies, w.owner, nil, w.role)
		},
	} {
		root, journal := w.state()
		o, err := build()
		require.ErrorIs(t, err, errScopedAdmission, label)
		require.Nil(t, o, label)
		e.assertRefusalState(root, journal)
	}
	var typedNil *scopedReadmissionNativeOwner
	require.True(t, typedNil.IsInterfaceNil())
	require.False(t, e.native.IsInterfaceNil())

	set, reference, err := e.native.ReadAdmissionAuthority(e.context, w.scope, w.d.issuer)
	require.NoError(t, err)
	require.Equal(t, e.admission, set, "exactly the installed admission set")
	require.Equal(t, w.outer, reference, "exactly the purpose head's VERSION reference")

	for _, scope := range map[string][]byte{
		"another programme": qualRecordFrame([]byte("n"), w.owner, []byte("other programme")),
		"another owner":     qualRecordFrame([]byte("n"), bytes.Repeat([]byte{2}, 32), w.d.program),
		"another domain":    qualRecordFrame([]byte("m"), w.owner, w.d.program),
		"no scope":          nil,
	} {
		e.deny(errScopedAdmission, func() error {
			_, _, err := e.native.ReadAdmissionAuthority(e.context, scope, w.d.issuer)
			return err
		})
		e.deny(errScopedAdmission, func() error {
			_, err := e.native.ReadCompetentReadmissionCoapproval(e.context, scope, w.d.issuer)
			return err
		})
		e.deny(errScopedAdmission, func() error {
			return e.native.VerifyReadmissionHistory(e.context, scope, w.d.issuer, e.history.head, true)
		})
	}
	e.deny(errReadmissionCoapprovalUnappointed, func() error {
		_, err := e.native.ReadCompetentReadmissionCoapproval(e.context, w.scope, w.d.issuer)
		return err
	})
	e.deny(errReadmissionHistoryUnavailable, func() error {
		return e.native.VerifyReadmissionHistory(e.context, w.scope, w.d.issuer, e.history.head, true)
	})
	root, journal := w.state()
	_, _, err = typedNil.ReadAdmissionAuthority(e.context, w.scope, w.d.issuer)
	require.ErrorIs(t, err, errScopedAdmission)
	e.assertRefusalState(root, journal)

	root, journal = w.state()
	_, err = typedNil.ReadCompetentReadmissionCoapproval(e.context, w.scope, w.d.issuer)
	require.ErrorIs(t, err, errScopedAdmission)
	e.assertRefusalState(root, journal)

	root, journal = w.state()
	require.ErrorIs(t, typedNil.VerifyReadmissionHistory(e.context, w.scope, w.d.issuer, e.history.head, true), errScopedAdmission)
	e.assertRefusalState(root, journal)

	wrongRole, err := newScopedReadmissionNativeOwner(w.records, bodies, w.owner, w.d.program, []byte("another role"))
	require.NoError(t, err)
	e.deny(errScopedAdmission, func() error {
		_, _, err := wrongRole.ReadAdmissionAuthority(e.context, w.scope, w.d.issuer)
		return err
	})
}

// E2.
func TestQualClaudeSP231EngNativeCompositionHoldsPositiveAdmission(t *testing.T) {
	e := qualClaudeSP231EngNew(t, true)
	evidence := e.evidence(e.d)
	for _, apply := range []bool{false, true} {
		e.deny(errReadmissionHistoryUnavailable, func() error { return e.readmit(e.d, e.native, e.native, evidence, apply) })
		e.deny(errReadmissionCoapprovalUnappointed, func() error { return e.readmit(e.d, e.history, e.native, evidence, apply) })
	}
	root, journal := e.w.state()
	require.ErrorIs(t, e.w.records.checkReadmissionAt(e.context, e.d), errScopedAdmission)
	e.assertRefusalState(root, journal)
	e.legacyRefused()
}

// E3.
func TestQualClaudeSP231EngReadmissionUnderRealCurrentAuthority(t *testing.T) {
	e := qualClaudeSP231EngNew(t, true)
	d := e.d
	_, ctx, keys := qualR3Fixture(t, 200)
	good := e.evidence(d)

	forged := good
	forged.admission = e.admissionProof(d, "READMISSION", e.admission, keys["REGISTER_TOKEN"])
	e.deny(errInvalidAuthoritySignatures, func() error { return e.readmit(d, e.history, e.auth, forged, true) })

	another := e.admission
	another.id, another.hash, another.version = ctx.independent.setID, ctx.independent.bodyHash, binary.BigEndian.Uint64(ctx.independent.version)
	named := good
	named.admission = e.admissionProof(d, "READMISSION", another, keys["REGISTER_TOKEN"])
	e.deny(errCertificate, func() error { return e.readmit(d, e.history, e.auth, named, true) })

	stale := d
	stale.authority = bytes.Repeat([]byte{7}, 32)
	e.deny(errScopedAdmission, func() error { return e.readmit(stale, e.history, e.auth, e.evidence(stale), true) })

	coByAdmission := good
	coByAdmission.coapproval = qualClaudeSP231EngSigned(e.raw(d, "READMISSION", "coapproval", e.auth.co, qualSP231Hash("READMISSION", e.body(d))), e.keys)
	e.deny(errInvalidAuthoritySignatures, func() error { return e.readmit(d, e.history, e.auth, coByAdmission, true) })

	root, journal := e.w.state()
	require.NoError(t, e.readmit(d, e.history, e.auth, good, false))
	after, afterJournal := e.w.state()
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.NoError(t, e.readmit(d, e.history, e.auth, good, true))
	require.NoError(t, e.w.records.checkReadmissionAt(e.context, d))
	e.legacyRefused()
}

// qualClaudeSP231EngRotate installs a SYNTHETIC successor of the admission set
// (new roster, version+1, predecessor = the installed body) as the scope's
// REGISTER_TOKEN_ADMISSION purpose head. No production rotation producer is
// exercised; this only moves the head that the native reader follows.
func qualClaudeSP231EngRotate(t *testing.T, e *qualClaudeSP231Eng) (scopedAuthoritySet, []stded.PrivateKey, []byte) {
	t.Helper()
	_, ctx, _ := qualR3Fixture(t, 200)
	old := ctx.admission.body
	fields := qualA38Split(old)
	members, keys := qualA38Keys(9)
	version := binary.BigEndian.Uint64(fields[2]) + 1
	fields[2] = qualA38U64(version)
	fields[5] = qualRecordFrame(members...)
	fields[7] = bytes.Clone(ctx.admission.version)
	fields[8] = bytes.Clone(ctx.admission.bodyHash)
	body := qualRecordFrame(fields...)
	hash := qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
	outer := qualSP231Hash("VERSION", e.w.scope, e.w.outer, body)
	key := func(kind string, identity []byte) []byte {
		return append([]byte(scopedAdmissionPrefix+kind+"@"), identity...)
	}
	qualRecordPut(t, e.w.f.store, key("version", outer), qualRecordFrame(e.w.scope, e.w.outer, body))
	qualRecordPut(t, e.w.f.store, key("current", qualSP231Hash("SCOPE", e.w.scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(e.w.scope, outer))
	_, err := e.w.f.store.Commit()
	require.NoError(t, err)
	set := scopedAuthoritySet{id: bytes.Clone(ctx.admission.setID), hash: hash, version: version, threshold: 3, members: members,
		predecessor: bytes.Clone(ctx.admission.bodyHash), predecessorVersion: binary.BigEndian.Uint64(ctx.admission.version)}
	return set, keys, outer
}

// E4.
func TestQualClaudeSP231EngWithdrawalAndReadmissionFollowCurrentAuthority(t *testing.T) {
	e := qualClaudeSP231EngNew(t, true)
	d := e.d
	require.NoError(t, e.readmit(d, e.history, e.auth, e.evidence(d), true))
	newSet, newKeys, newOuter := qualClaudeSP231EngRotate(t, e)
	read, reference, err := e.native.ReadAdmissionAuthority(e.context, e.w.scope, d.issuer)
	require.NoError(t, err)
	require.Equal(t, newSet, read)
	require.Equal(t, newOuter, reference)

	root, journal := e.w.state()
	require.ErrorIs(t, e.w.records.checkReadmissionAt(e.context, d), errScopedAdmission, "only the current authority backs a decision")
	e.assertRefusalState(root, journal)
	e.deny(errCertificate, func() error { return e.withdraw(d, e.withdrawal(d, e.admission, e.keys, e.w.outer), true) })
	e.deny(errCertificate, func() error { return e.withdraw(d, e.withdrawal(d, newSet, newKeys, e.w.outer), true) })
	require.NoError(t, e.withdraw(d, e.withdrawal(d, newSet, newKeys, newOuter), true))
	root, journal = e.w.state()
	require.ErrorIs(t, e.w.records.checkReadmissionAt(e.context, d), errScopedAdmission)
	e.assertRefusalState(root, journal)

	e.history.legacy = false
	e.history.head = scopedReadmissionHead{d.generation, d.ordinal, e.id(d), true}
	fresh := e.successor(d, "SYNTHETIC second adjudication")
	e.deny(errScopedAdmission, func() error { return e.readmit(fresh, e.history, e.auth, e.evidence(fresh), true) })
	fresh.authority = bytes.Clone(newOuter)
	e.admission, e.keys = newSet, newKeys
	require.NoError(t, e.readmit(fresh, e.history, e.auth, e.evidence(fresh), true))
	require.NoError(t, e.w.records.checkReadmissionAt(e.context, fresh))
	e.legacyRefused()
}

// E5.
func TestQualClaudeSP231EngReplay(t *testing.T) {
	e := qualClaudeSP231EngNew(t, true)
	d := e.d
	first := e.evidence(d)
	require.NoError(t, e.readmit(d, e.history, e.auth, first, true))
	e.deny(errScopedAdmission, func() error { return e.readmit(d, e.history, e.auth, first, true) })
	e.legacyRefused()

	proof := e.withdrawal(d, e.admission, e.keys, e.current)
	require.NoError(t, e.withdraw(d, proof, true))
	root, journal := e.w.state()
	require.NoError(t, e.withdraw(d, proof, true), "an exact repeat of an effective withdrawal is accepted")
	after, afterJournal := e.w.state()
	require.Equal(t, root, after, "and writes nothing")
	require.Equal(t, journal, afterJournal)

	e.history.legacy = false
	e.history.head = scopedReadmissionHead{d.generation, d.ordinal, e.id(d), true}
	e.deny(errScopedAdmission, func() error { return e.readmit(d, e.history, e.auth, first, true) })

	fresh := e.successor(d, "SYNTHETIC second adjudication")
	require.NoError(t, e.readmit(fresh, e.history, e.auth, e.evidence(fresh), true))
	e.deny(errScopedAdmission, func() error { return e.withdraw(d, proof, true) })
	require.NoError(t, e.w.records.checkReadmissionAt(e.context, fresh), "the replayed withdrawal did not reach the new generation")
	root, journal = e.w.state()
	require.ErrorIs(t, e.w.records.checkReadmissionAt(e.context, d), errScopedAdmission)
	e.assertRefusalState(root, journal)
	e.legacyRefused()
}

// E6.
func TestQualClaudeSP231EngWithdrawalAndReadmissionOrder(t *testing.T) {
	t.Run("readmission_needs_the_withdrawal_first", func(t *testing.T) {
		e := qualClaudeSP231EngNew(t, false)
		e.deny(errScopedAdmission, func() error { return e.readmit(e.d, e.history, e.auth, e.evidence(e.d), true) })
		require.Equal(t, admissionDecisionAdmitted, e.w.status(e.w.d))
		e.w.withdrawn()
		// SYNTHETIC inconsistent native state, not producible by the product:
		// the decision's tombstone is present but the issuer's standing is back
		// in force. The ended standing alone must still refuse.
		standing := append([]byte(scopedAdmissionPrefix+"standing@"), qualSP231Hash("STANDING", e.w.scope, e.w.d.issuer)...)
		qualRecordPut(t, e.w.f.store, standing, scopedStandingInForce)
		e.deny(errScopedAdmission, func() error { return e.readmit(e.d, e.history, e.auth, e.evidence(e.d), true) })
		qualRecordPut(t, e.w.f.store, standing, scopedStandingWithdrawn)
		require.NoError(t, e.readmit(e.d, e.history, e.auth, e.evidence(e.d), true))
	})
	t.Run("next_generation_needs_the_withdrawal_first", func(t *testing.T) {
		e := qualClaudeSP231EngNew(t, true)
		require.NoError(t, e.readmit(e.d, e.history, e.auth, e.evidence(e.d), true))
		e.history.legacy = false
		e.history.head = scopedReadmissionHead{e.d.generation, e.d.ordinal, e.id(e.d), false}
		fresh := e.successor(e.d, "SYNTHETIC premature adjudication")
		e.deny(errScopedAdmission, func() error { return e.readmit(fresh, e.history, e.auth, e.evidence(fresh), true) })
		require.NoError(t, e.w.records.checkReadmissionAt(e.context, e.d))
	})
	t.Run("withdrawal_effective_before_later_consumption_in_the_same_block", func(t *testing.T) {
		e := qualClaudeSP231EngNew(t, true)
		require.NoError(t, e.readmit(e.d, e.history, e.auth, e.evidence(e.d), true))
		require.NoError(t, e.w.records.checkReadmissionAt(e.context, e.d), "consumption before the withdrawal")
		require.NoError(t, e.withdraw(e.d, e.withdrawal(e.d, e.admission, e.keys, e.current), true))
		current, err := e.w.f.hook.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		require.Same(t, e.context, current, "the same evaluated header: no finality wait")
		root, journal := e.w.state()
		require.ErrorIs(t, e.w.records.checkReadmissionAt(e.context, e.d), errScopedAdmission, "consumption after the withdrawal")
		e.assertRefusalState(root, journal)
	})
}

// E7. Source census of the row's production files.
func TestQualClaudeSP231EngSourceCensus(t *testing.T) {
	rowFiles := map[string]bool{"scopedAdmissionRecords.go": true, "scopedReadmission.go": true, "scopedReadmissionBody.go": true,
		"scopedReadmissionNative.go": true, "admissionWithdrawal.go": true, "registrationWithdrawalIngress.go": true}
	owners := map[string]string{"newScopedReadmissionNativeOwner": "scopedReadmissionNative.go",
		"prepareReadmission": "scopedReadmission.go", "prepareReadmissionWithdrawal": "scopedReadmission.go"}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		parsed, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		if rowFiles[name] {
			seen++
			for _, spec := range parsed.Imports {
				path, err := strconv.Unquote(spec.Path.Value)
				require.NoError(t, err)
				require.NotEqual(t, "github.com/multiversx/mx-chain-go/vm/systemSmartContracts", path, name)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			ident, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if rowFiles[name] {
				require.NotContains(t, []string{"hasActiveGovernanceVote", "isProposalActive"}, ident.Name, name)
			}
			if owner, exists := owners[ident.Name]; exists {
				require.Equal(t, owner, name, "%s is referenced outside its own file: the versioned route would be installed", ident.Name)
			}
			return true
		})
	}
	require.Equal(t, len(rowFiles), seen, "every row file was read")
}

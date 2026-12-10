package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic fixtures for D01 refusal tests only. Every key is an
// ephemeral in-memory key; no appointment, controller independence, custody,
// mandatory-member condition or canonical finality is represented.

// qualClaudeR31D01Source wraps the existing labelled test source. The hook
// runs after the material is read, so a test can change the evaluated context
// between the owner's first and final context checks.
type qualClaudeR31D01Source struct {
	*qualD01AssessmentMaterial
	reads  int
	during func()
}

func (s *qualClaudeR31D01Source) IsInterfaceNil() bool { return s == nil }
func (s *qualClaudeR31D01Source) ReadAuthenticatedD01Assessment(context *HeaderTimeContext, statement []byte) (d01AssessmentMaterial, error) {
	s.reads++
	material, err := s.qualD01AssessmentMaterial.ReadAuthenticatedD01Assessment(context, statement)
	if s.during != nil {
		s.during()
	}
	return material, err
}

// qualClaudeR31D01Current is a test-only recorder at the SP2-22/23 boundary.
// Its nil return is NOT canonical finality evidence. It exists so a refusal
// test shows that the owner's own guard refuses, not this supplier.
type qualClaudeR31D01Current struct {
	calls   int
	request d01CurrentizationRequest
	during  func()
}

func (s *qualClaudeR31D01Current) IsInterfaceNil() bool { return s == nil }
func (s *qualClaudeR31D01Current) VerifyCanonicalD01Currentization(_ *HeaderTimeContext, r d01CurrentizationRequest) error {
	s.calls++
	s.request = r
	if s.during != nil {
		s.during()
	}
	return nil
}

type qualClaudeR31D01World struct {
	store    *qualNativeStore
	gate     *LocalDependencyGate
	c        *registrationRecords
	boundary *RollbackContainment
	clock    *qualUnboundHeaderTime
	ctx      *HeaderTimeContext
	time     HeaderTimeSource
	domain   []byte
	bounds   authorityBodyBounds
	source   *qualClaudeR31D01Source
	current  *qualClaudeR31D01Current
	owner    *d01EnrollmentAssessmentOwner
	producer *d01EnrollmentProducer
	cda, fca qualSP227Binding
	account  []byte
	private  crypto.PrivateKey
	attestor []byte
	nextTime uint64
}

func qualClaudeR31D01NewWorld(t *testing.T, programme string) *qualClaudeR31D01World {
	t.Helper()
	w := &qualClaudeR31D01World{nextTime: 101}
	for _, r := range qualSP227Rosters(t) {
		if r.Programme == programme && r.Role == scopedCDA {
			w.cda = r
		}
		if r.Programme == programme && r.Role == scopedFCA {
			w.fca = r
		}
	}
	require.NotEmpty(t, w.cda.ID)
	require.NotEmpty(t, w.fca.ID)
	w.store = qualRegistrationStore(t, 0)
	// Existing accounted genesis counter geometry, fixture only.
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, 2)
	binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedExemptKey())+16))
	qualRecordPut(t, w.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err := w.store.Commit()
	require.NoError(t, err)
	w.gate = sp238Gate(t, w.store)
	w.c = w.gate.codec
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(t, err)
	w.clock, _ = qualHeaderTimeOwnerAndFlags(t)
	w.ctx = qualGovernedContext(t, w.clock, core.MetachainShardId, 100)
	w.time = qualClockSource(w.clock, w.store)
	w.domain = sp226Hash([]byte("labelled synthetic claude r31 D01 refusal domain"))
	w.bounds = authorityBodyBounds{4096, 2048, 64, 10}
	w.source = &qualClaudeR31D01Source{qualD01AssessmentMaterial: &qualD01AssessmentMaterial{}}
	w.current = &qualClaudeR31D01Current{}
	w.owner, err = newD01EnrollmentAssessmentOwner(w.gate, w.time, w.domain, w.bounds, w.source, w.current)
	require.NoError(t, err)
	w.producer, err = newD01EnrollmentProducer(w.gate, w.boundary, w.time, w.owner, w.domain, w.bounds, RegistrationResourceLimits{100, 1 << 20, 100})
	require.NoError(t, err)
	var public crypto.PublicKey
	w.private, public = signing.NewKeyGenerator(ed25519.NewEd25519()).GeneratePair()
	w.attestor, err = public.ToByteArray()
	require.NoError(t, err)
	w.account = sp226Hash([]byte("labelled synthetic claude r31 owner " + programme))
	return w
}

// Each digest is a labelled test input, never an actual authenticated fact.
func (w *qualClaudeR31D01World) material(statement []byte) d01AssessmentMaterial {
	return d01AssessmentMaterial{statementHash: w.c.hasher.Compute(string(statement)), attestor: bytes.Clone(w.attestor),
		competentAppointment: sp226Hash([]byte("claude r31 test-only appointment")),
		roleScope:            sp226Hash([]byte("claude r31 test-only role scope")),
		controllerCustody:    sp226Hash([]byte("claude r31 test-only controller custody")),
		mandatoryMembers:     sp226Hash([]byte("claude r31 test-only mandatory members")),
		keyControl:           sp226Hash([]byte("claude r31 test-only key control"))}
}

// admit makes the test source authenticate exactly this statement and returns
// the attestor's valid proof over the source's own material.
func (w *qualClaudeR31D01World) admit(t *testing.T, statement []byte) []byte {
	t.Helper()
	w.source.statement, w.source.material, w.source.err = bytes.Clone(statement), w.material(statement), nil
	return qualD01AssessmentProof(t, w.c, statement, w.private, w.source.material)
}

func (w *qualClaudeR31D01World) enrollment(t *testing.T) (*d01EnrollmentBody, []byte, []byte) {
	t.Helper()
	cdaRaw, fcaRaw := qualD01AuthorityBody(w.cda, w.account), qualD01AuthorityBody(w.fca, w.account)
	body, err := w.producer.enrollmentBody(cdaRaw, fcaRaw)
	require.NoError(t, err)
	return body, cdaRaw, fcaRaw
}

// A later evaluated header replaces the context the caller holds.
func (w *qualClaudeR31D01World) invalidateContext(t *testing.T) {
	t.Helper()
	_ = qualGovernedContext(t, w.clock, core.MetachainShardId, w.nextTime)
	w.nextTime++
}

func (w *qualClaudeR31D01World) refreshContext(t *testing.T) {
	t.Helper()
	w.ctx = qualGovernedContext(t, w.clock, core.MetachainShardId, w.nextTime)
	w.nextTime++
}

func qualClaudeR31D01Facts(m d01AssessmentMaterial) [][]byte {
	return [][]byte{m.competentAppointment, m.roleScope, m.controllerCustody, m.mandatoryMembers, m.keyControl}
}

func qualClaudeR31D01SetFact(m *d01AssessmentMaterial, i int, value []byte) {
	switch i {
	case 0:
		m.competentAppointment = value
	case 1:
		m.roleScope = value
	case 2:
		m.controllerCustody = value
	case 3:
		m.mandatoryMembers = value
	case 4:
		m.keyControl = value
	}
}

// requireValidAttestation proves independently that the proof's signature
// is the attestor's valid signature over the facts the proof itself carries,
// so a refusal cannot come from the signature check.
func qualClaudeR31D01RequireValidAttestation(t *testing.T, c *registrationRecords, statement, proof, attestor []byte) {
	t.Helper()
	p, err := c.unframeBatch(true, proof, 6)
	require.NoError(t, err)
	preimage := qualRecordFrame(append([][]byte{[]byte(d01AssessmentTag), statement}, p[:5]...)...)
	key, err := signing.NewKeyGenerator(ed25519.NewEd25519()).PublicKeyFromByteArray(attestor)
	require.NoError(t, err)
	require.NoError(t, (&singlesig.Ed25519Signer{}).Verify(key, c.hasher.Compute(string(preimage)), p[5]))
}

// D01-26b: the authenticated attestor validly signs proof facts that differ
// from the independently authenticated material. The signature is valid,
// so only the fact equality at d01EnrollmentAssessment.go:116 can refuse.
func TestQualClaudeR31D01SignedFactsMustEqualAuthenticatedMaterial(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control: exact material is accepted")
	authenticated := w.source.material
	for i := 0; i < 5; i++ {
		signed := authenticated
		qualClaudeR31D01SetFact(&signed, i, sp226Hash([]byte("claude r31 test-only different signed fact")))
		require.NotEqual(t, qualClaudeR31D01Facts(authenticated)[i], qualClaudeR31D01Facts(signed)[i])
		altered := qualD01AssessmentProof(t, w.c, body.statement, w.private, signed)
		qualClaudeR31D01RequireValidAttestation(t, w.c, body.statement, altered, w.attestor)
		require.Equal(t, authenticated, w.source.material)
		reads := w.source.reads
		require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, altered), errD01Enrollment, "fact %d", i)
		require.Equal(t, reads+1, w.source.reads, "the independent material was read")
	}
}

// D01-25: the authenticated material carries a fact of the wrong length and
// the attestor validly signs the identical proof field. Equality holds, so
// only the length conjunct at d01EnrollmentAssessment.go:116 can refuse.
func TestQualClaudeR31D01AuthenticatedFactsMustBeDigests(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control: exact material is accepted")
	authenticated := w.source.material
	for _, wrong := range [][]byte{[]byte("claude r31 short fact"), append(sp226Hash([]byte("claude r31 long fact")), 0x01)} {
		require.NotEqual(t, w.c.hasher.Size(), len(wrong))
		for i := 0; i < 5; i++ {
			m := authenticated
			qualClaudeR31D01SetFact(&m, i, wrong)
			w.source.material = m
			p := qualD01AssessmentProof(t, w.c, body.statement, w.private, m)
			qualClaudeR31D01RequireValidAttestation(t, w.c, body.statement, p, w.attestor)
			require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, p), errD01Enrollment, "fact %d length %d", i, len(wrong))
		}
	}
	w.source.material = authenticated
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control after restoring the material")
}

// D01-27 and D01-28: the authenticated attestor is a member of the CDA or the
// FCA roster and signs validly with that member's own key. Only the roster
// independence loop at d01EnrollmentAssessment.go:120-126 can refuse.
func TestQualClaudeR31D01AttestorOutsideBothRosters(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control: an outside attestor is accepted")
	for _, roster := range []qualSP227Binding{w.cda, w.fca} {
		require.Len(t, roster.Members, 5)
		for i, member := range roster.Members {
			m := w.material(body.statement)
			m.attestor = bytes.Clone(member)
			w.source.material = m
			p := qualD01AssessmentProof(t, w.c, body.statement, roster.Private[i], m)
			qualClaudeR31D01RequireValidAttestation(t, w.c, body.statement, p, member)
			require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, p), errD01Enrollment,
				"%s member %d attests", roster.Role, i)
		}
	}
}

// D01-19: the statement keeps the enrollment tag and the exact CDA and FCA
// bodies but frames a different scope. The source and the attestor see only
// the re-encoded body statement, so only the exact statement equality at
// d01EnrollmentAssessment.go:101 can refuse.
func TestQualClaudeR31D01StatementMustEqualEnrollmentBody(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cdaRaw, fcaRaw := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control: the exact statement is accepted")
	programme := []byte(w.cda.Programme)
	for _, scope := range [][]byte{
		qualRecordFrame(sp226Hash([]byte("claude r31 foreign domain")), w.account, programme),
		qualRecordFrame(w.domain, sp226Hash([]byte("claude r31 other owner")), programme),
		qualRecordFrame(w.domain, w.account, []byte("synthetic-sp2-03-programme-3")),
		[]byte("claude r31 test-only unframed scope"),
	} {
		statement := qualRecordFrame([]byte(d01EnrollmentTag), scope, cdaRaw, fcaRaw)
		fields, err := w.c.unframeBatch(true, statement, 4)
		require.NoError(t, err)
		reencoded, err := w.producer.enrollmentBody(fields[2], fields[3])
		require.NoError(t, err)
		require.Equal(t, body.statement, reencoded.statement)
		require.NotEqual(t, body.statement, statement)
		require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, statement, proof), errD01Enrollment)
	}
}

// D01-33: the independent source is read while the context is current, and
// the evaluated context then changes before the owner returns. Every other
// check passes, so only the final re-check at d01EnrollmentAssessment.go:135
// can refuse.
func TestQualClaudeR31D01AssessmentFinalContextRecheck(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control: a stable context is accepted")
	reads := w.source.reads
	w.source.during = func() { w.invalidateContext(t) }
	require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), errD01Enrollment)
	require.Equal(t, reads+1, w.source.reads, "the first context check passed and the source was read")
	w.source.during = nil
	w.refreshContext(t)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "control in the next context")
}

func qualClaudeR31D01LongIDBody(roster qualSP227Binding, owner []byte, id []byte) []byte {
	return qualRecordFrame([]byte(authorityBodyTag), id, certificateNumber(0), []byte("ED25519_M_OF_N"),
		certificateNumber(roster.Threshold), qualRecordFrame(roster.Members...),
		qualRecordFrame([]byte(roster.Role), owner, []byte(roster.Programme)), nil, nil)
}

// D01-29: an enrollment statement within the record bound whose assessment
// preimage (tag, statement and five facts) exceeds it. Stable set IDs within
// the reviewed field bound make the statement long. The accepted control uses
// the same fixture with set IDs one byte shorter, whose preimage still fits.
// In the over-bound case the attestor signs the digest an unchecked failed
// frame would leave (an empty preimage), so only the frame error check at
// d01EnrollmentAssessment.go:127-129 can refuse.
func TestQualClaudeR31D01AssessmentPreimageFrameBound(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	facts := qualClaudeR31D01Facts(w.material(nil))
	preimage := func(statement []byte) ([]byte, error) {
		return w.c.frameBatch(true, append([][]byte{[]byte(d01AssessmentTag), statement}, facts...)...)
	}
	bodyFor := func(n int) (*d01EnrollmentBody, error) {
		cdaRaw := qualClaudeR31D01LongIDBody(w.cda, w.account, bytes.Repeat([]byte{'c'}, n))
		fcaRaw := qualClaudeR31D01LongIDBody(w.fca, w.account, bytes.Repeat([]byte{'f'}, n))
		return w.producer.enrollmentBody(cdaRaw, fcaRaw)
	}
	over := 0
	var body *d01EnrollmentBody
	for n := 1; n <= w.bounds.fieldBytes && body == nil; n++ {
		candidate, err := bodyFor(n)
		if err != nil {
			continue
		}
		if _, err = preimage(candidate.statement); err != nil {
			body, over = candidate, n
		}
	}
	require.NotNil(t, body, "a statement within the record bound whose preimage exceeds it")
	require.Greater(t, over, 1)

	// Accepted control: the same fixture, only the set-ID length one byte
	// shorter. The assessment itself accepts it.
	fits, err := bodyFor(over - 1)
	require.NoError(t, err)
	fitPreimage, err := preimage(fits.statement)
	require.NoError(t, err)
	require.LessOrEqual(t, len(fitPreimage), w.c.maxBytes)
	reads := w.source.reads
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, fits.statement, w.admit(t, fits.statement)),
		"control: set IDs of length %d, preimage %d bytes within the bound", over-1, len(fitPreimage))
	require.Equal(t, reads+1, w.source.reads)

	// Over-bound case: set IDs of length over, nothing else changed.
	require.LessOrEqual(t, len(body.statement), w.c.maxBytes)
	fields, err := w.c.unframeBatch(true, body.statement, 4)
	require.NoError(t, err)
	require.Equal(t, []byte(d01EnrollmentTag), fields[0])
	require.Greater(t, len(qualRecordFrame(append([][]byte{[]byte(d01AssessmentTag), body.statement}, facts...)...)), w.c.maxBytes)

	w.source.statement, w.source.material = bytes.Clone(body.statement), w.material(body.statement)
	require.Equal(t, facts, qualClaudeR31D01Facts(w.source.material))
	for _, digest := range [][]byte{
		w.c.hasher.Compute(""),
		w.c.hasher.Compute(string(qualRecordFrame(append([][]byte{[]byte(d01AssessmentTag), body.statement}, facts...)...))),
	} {
		sig, err := (&singlesig.Ed25519Signer{}).Sign(w.private, digest)
		require.NoError(t, err)
		proof := qualRecordFrame(append(append([][]byte(nil), facts...), sig)...)
		reads := w.source.reads
		require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), errD01Enrollment,
			"set IDs of length %d", over)
		require.Equal(t, reads+1, w.source.reads, "the statement, selection and proof frame passed and the source was read")
	}
}

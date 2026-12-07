package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// H03 candidate construction, synthetic only. Neither an endpoint nor an
// appointment. The independent competent and canonical history owners must
// supply actual authenticated evidence; a roster, signature or CEB alone
// cannot supply their conclusions.
var errD01Enrollment = errors.New("DRWA D01 holder enrollment unavailable")

const (
	d01EnrollmentTag    = "DRWA/D01/SYNTHETIC_HOLDER_ENROLLMENT/candidate1"
	d01ControlTag       = "DRWA/D01/SYNTHETIC_KEY_CONTROL/candidate1"
	d01CurrentTag       = "DRWA/D01/SYNTHETIC_HOLDER_CURRENT/candidate1"
	d01EnrollmentPrefix = core.ProtectedKeyPrefix + "DRWA@d01SyntheticEnrollment@"
	d01CurrentPrefix    = core.ProtectedKeyPrefix + "DRWA@d01SyntheticCurrent@"
)

// The independently admitted owner authenticates the competent selection,
// actual scope, role eligibility, custody/controller independence, mandatory
// members and key-control evidence before first reference. In H03.2 this
// means the exact M199 material and narrow C01 R4-A scope, not a substitute
// roster. H03.1/.3-.6 require each programme's own sealed reviewed builder
// material. An assessment must not treat a documentary label as authority.
// For currentization
// it must independently authenticate the retained enrollment and activation,
// actual current authority versions, CEB/profile and evaluated execution
// parent. The current check must be repeated on every use, never inferred
// from local presence. No implementation or fallback is selected here.
type d01EnrollmentEvidenceOwner interface {
	VerifyD01EnrollmentAssessment(*HeaderTimeContext, []byte, []byte) error
	VerifyD01CurrentEffectivity(*HeaderTimeContext, HolderAppliedPlaneBinding, []byte, []byte) error
	IsInterfaceNil() bool
}

type d01EnrollmentProducer struct {
	gate     *LocalDependencyGate
	boundary *RollbackContainment
	time     HeaderTimeSource
	evidence d01EnrollmentEvidenceOwner
	domain   []byte
	bodies   *authorityBodyCodec
	budget   *scopedAdmissionRecords
}

func newD01EnrollmentProducer(gate *LocalDependencyGate, boundary *RollbackContainment, time HeaderTimeSource,
	evidence d01EnrollmentEvidenceOwner, domain []byte, bounds authorityBodyBounds, limits RegistrationResourceLimits) (*d01EnrollmentProducer, error) {
	if gate == nil || gate.codec == nil || gate.current == nil || boundary == nil || check.IfNil(time) || check.IfNil(evidence) ||
		time.GetAccountsAdapter() != gate.codec.state.accounts || len(domain) != gate.codec.hasher.Size() ||
		limits.Records == 0 || limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return nil, errD01Enrollment
	}
	owned := false
	for _, store := range boundary.stores {
		owned = owned || store == gate.codec.state.accounts
	}
	if !owned {
		return nil, errD01Enrollment
	}
	bodies, err := newAuthorityBodyCodec(gate.codec, bounds)
	if err != nil {
		return nil, err
	}
	budget := &scopedAdmissionRecords{codec: gate.codec, limits: scopedAdmissionLimits{recordBytes: gate.codec.maxBytes,
		records: limits.Records, retainedBytes: limits.RetainedBytes, newRecordsPerEpoch: limits.NewRecordsPerEpoch}}
	return &d01EnrollmentProducer{gate, boundary, time, evidence, bytes.Clone(domain), bodies, budget}, nil
}

func (p *d01EnrollmentProducer) context(context *HeaderTimeContext) (uint32, error) {
	if p == nil || context == nil {
		return 0, errD01Enrollment
	}
	current, err := p.time.EvaluatedHeaderTimeContext()
	if err != nil || current != context {
		return 0, errD01Enrollment
	}
	_, epoch, release, err := context.Lease()
	if err != nil {
		return 0, err
	}
	defer release()
	return epoch, nil
}

func d01SyntheticProgramme(programme []byte) bool {
	switch string(programme) {
	case "synthetic-sp2-03-programme-1", "synthetic-sp2-03-programme-2", "synthetic-sp2-03-programme-3",
		"synthetic-sp2-03-programme-4", "synthetic-sp2-03-programme-5", "synthetic-sp2-03-programme-6":
		return true
	default:
		return false
	}
}

type d01EnrollmentBody struct {
	scope, statement, assessment []byte
	cda, fca                     *authorityBody
}

// Enrollment is scoped before first reference; initial H03 versions are
// zero. Rotation is not an implicit second initial enrollment.
func (p *d01EnrollmentProducer) enrollmentBody(cdaRaw, fcaRaw []byte) (*d01EnrollmentBody, error) {
	cda, err := p.bodies.decode(cdaRaw)
	if err != nil {
		return nil, err
	}
	fca, err := p.bodies.decode(fcaRaw)
	if err != nil || !bytes.Equal(cda.role, []byte(scopedCDA)) || !bytes.Equal(fca.role, []byte(scopedFCA)) ||
		!bytes.Equal(cda.owner, fca.owner) || !bytes.Equal(cda.programme, fca.programme) ||
		!d01SyntheticProgramme(cda.programme) || binary.BigEndian.Uint64(cda.version) != 0 ||
		binary.BigEndian.Uint64(fca.version) != 0 || len(cda.predecessorHash) != 0 || len(fca.predecessorHash) != 0 ||
		len(cda.members) != 5 || len(fca.members) != 5 || cda.threshold != 3 || fca.threshold != 3 ||
		validateProgrammeAuthorityIndependentPair(cda.id, fca.id, cda.members, fca.members) != nil {
		return nil, errD01Enrollment
	}
	scope, err := p.gate.codec.frameBatch(true, p.domain, cda.owner, cda.programme)
	if err != nil {
		return nil, err
	}
	statement, err := p.gate.codec.frameBatch(true, []byte(d01EnrollmentTag), scope, cda.raw, fca.raw)
	if err != nil {
		return nil, err
	}
	return &d01EnrollmentBody{scope: scope, statement: statement, cda: cda, fca: fca}, nil
}

func (p *d01EnrollmentProducer) controlDigest(statement, assessment []byte) ([]byte, error) {
	if len(assessment) == 0 {
		return nil, errD01Enrollment
	}
	raw, err := p.gate.codec.frameBatch(true, []byte(d01ControlTag), statement, assessment)
	if err != nil {
		return nil, err
	}
	return p.gate.codec.hasher.Compute(string(raw)), nil
}

// The threshold proof has canonical bounded (index, signature) entries.
// It proves only threshold control, not all-member or human independence.
func (p *d01EnrollmentProducer) verifyKeyControl(set *authorityBody, digest, raw []byte) error {
	c := p.gate.codec
	entries, err := registrationBoundedFields(c, raw, int(set.threshold), len(set.members), c.maxBytes)
	if err != nil {
		return err
	}
	indices := make([]uint64, len(entries))
	signatures := make([][]byte, len(entries))
	for i, entry := range entries {
		f, e := c.unframeBatch(true, entry, 2)
		if e != nil || len(f[0]) != 8 {
			return errD01Enrollment
		}
		indices[i], signatures[i] = binary.BigEndian.Uint64(f[0]), f[1]
	}
	return verifyProgrammeAuthoritySignatures("ED25519_M_OF_N", set.threshold, set.members, indices, signatures,
		digest, uint64(p.bodies.bounds.maxMembers), uint64(c.hasher.Size()))
}

func (p *d01EnrollmentProducer) checkedRecord(body *d01EnrollmentBody, assessment, cdaProof, fcaProof []byte) ([]byte, error) {
	digest, err := p.controlDigest(body.statement, assessment)
	if err != nil {
		return nil, err
	}
	if p.verifyKeyControl(body.cda, digest, cdaProof) != nil || p.verifyKeyControl(body.fca, digest, fcaProof) != nil {
		return nil, errD01Enrollment
	}
	return p.gate.codec.frameBatch(true, body.statement, assessment, cdaProof, fcaProof)
}

func (p *d01EnrollmentProducer) enrollmentKey(scope []byte) []byte {
	return append([]byte(d01EnrollmentPrefix), p.gate.codec.hasher.Compute(string(scope))...)
}

// storeUnique is performed only inside the original native journal. The
// existing permanent budget accounts for the exact retained bytes.
func (p *d01EnrollmentProducer) storeUnique(key, value []byte, epoch uint32) error {
	account, err := p.gate.codec.state.systemAccount()
	if err != nil {
		return err
	}
	old, _, err := account.RetrieveValue(key)
	if err != nil || len(old) != 0 {
		return errD01Enrollment
	}
	return p.budget.retain(account, epoch, scopedAdmissionWrite{key, value})
}

func (p *d01EnrollmentProducer) retainEnrollment(operation *rollbackOperation, context *HeaderTimeContext,
	cdaRaw, fcaRaw, assessment, cdaProof, fcaProof []byte) error {
	epoch, err := p.context(context)
	if err != nil {
		return err
	}
	return operation.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		body, err := p.enrollmentBody(cdaRaw, fcaRaw)
		if err != nil {
			return err
		}
		raw, err := p.checkedRecord(body, assessment, cdaProof, fcaProof)
		if err != nil {
			return err
		}
		if err = verifyReadOnlyNativeState(p.boundary.stores, func() error {
			return p.evidence.VerifyD01EnrollmentAssessment(context, bytes.Clone(body.statement), bytes.Clone(assessment))
		}, errD01Enrollment); err != nil {
			return err
		}
		_, _, release, err := context.Lease()
		if err != nil {
			return err
		}
		defer release()
		return p.storeUnique(p.enrollmentKey(body.scope), raw, epoch)
	})
}

func (p *d01EnrollmentProducer) readEnrollment(scope []byte) (*d01EnrollmentBody, []byte, error) {
	_, raw, err := p.gate.replica(p.enrollmentKey(scope))
	if err != nil {
		return nil, nil, err
	}
	c := p.gate.codec
	f, err := c.unframeBatch(true, raw, 4)
	if err != nil {
		return nil, nil, err
	}
	fields, err := c.unframeBatch(true, f[0], 4)
	if err != nil || !bytes.Equal(fields[0], []byte(d01EnrollmentTag)) {
		return nil, nil, errD01Enrollment
	}
	body, err := p.enrollmentBody(fields[2], fields[3])
	if err != nil || !bytes.Equal(body.scope, scope) || !bytes.Equal(body.statement, f[0]) {
		return nil, nil, errD01Enrollment
	}
	exact, err := p.checkedRecord(body, f[1], f[2], f[3])
	if err != nil || !bytes.Equal(exact, raw) {
		return nil, nil, errD01Enrollment
	}
	body.assessment = bytes.Clone(f[1])
	return body, c.hasher.Compute(string(raw)), nil
}

// verifyInitialHolderEnrollment is the independent D01 first-reference read
// for the original bootstrap owner. It does not install the sets or assert
// a current activated CEB. The exact admitted material is required again,
// and the retained independent assessment is rechecked in native context.
func (p *d01EnrollmentProducer) verifyInitialHolderEnrollment(context *HeaderTimeContext, cdaRaw, fcaRaw []byte) ([]byte, error) {
	if _, err := p.context(context); err != nil {
		return nil, err
	}
	request, err := p.enrollmentBody(cdaRaw, fcaRaw)
	if err != nil {
		return nil, err
	}
	body, digest, err := p.readEnrollment(request.scope)
	if err != nil || !bytes.Equal(body.statement, request.statement) {
		return nil, errD01Enrollment
	}
	if err = verifyReadOnlyNativeState(p.boundary.stores, func() error {
		return p.evidence.VerifyD01EnrollmentAssessment(context, bytes.Clone(body.statement), bytes.Clone(body.assessment))
	}, errD01Enrollment); err != nil {
		return nil, err
	}
	_, after, err := p.readEnrollment(request.scope)
	if err != nil || !bytes.Equal(after, digest) {
		return nil, errD01Enrollment
	}
	if _, err = p.context(context); err != nil {
		return nil, err
	}
	return digest, nil
}

// Currentization uses the existing SP2-26 verified local CEB and complete
// material, not a supplied roster or a claim of locality. The original
// authenticated activation binding and parent remain independently checked.
func (p *d01EnrollmentProducer) currentStatement(binding holderCurrentEnrollmentBinding) ([]byte, []byte, error) {
	b := binding.control
	c := p.gate.codec
	if !bytes.Equal(b.NetworkDomain, p.domain) || len(b.ActivationIntent) != c.hasher.Size() ||
		len(b.ActivationCommitment) != c.hasher.Size() {
		return nil, nil, errD01Enrollment
	}
	current, dependencies, err := p.gate.verifiedCurrentEpoch(b.Token, b.CEBEpoch)
	if err != nil || !bytes.Equal(current.hash, b.CEBHash) || !bytes.Equal(dependencies, b.DependencyHash) {
		return nil, nil, errD01Enrollment
	}
	ceb, err := decodeCEB(c, current.body)
	if err != nil || !bytes.Equal(ceb.programID, binding.programme) ||
		!bytes.Equal(ceb.holderFactorProfile, binding.policy.factorProfile) ||
		!bytes.Equal(ceb.eligibilityPolicy, binding.policy.eligibilityPolicy) ||
		!bytes.Equal(ceb.financialCrimePolicy, binding.policy.financialCrimePolicy) ||
		!bytes.Equal(ceb.travelRule, binding.policy.travelRule) {
		return nil, nil, errD01Enrollment
	}
	enrollment, digest, err := p.readEnrollment(binding.scope)
	if err != nil || !bytes.Equal(enrollment.cda.owner, binding.owner) || !bytes.Equal(enrollment.cda.programme, binding.programme) ||
		!holderAuthorityBodyMatches(enrollment.cda, binding.cda) || !holderAuthorityBodyMatches(enrollment.fca, binding.fca) ||
		!holderFinalAuthorityMatches(ceb, binding.cda) || !holderFinalAuthorityMatches(ceb, binding.fca) {
		return nil, nil, errD01Enrollment
	}
	identity, err := c.frameBatch(true, b.Token, certificateNumber(b.CEBEpoch))
	if err != nil {
		return nil, nil, err
	}
	statement, err := c.frameBatch(true, []byte(d01CurrentTag), binding.scope, identity, b.CEBHash, b.DependencyHash,
		b.ActivationIntent, b.ActivationCommitment, digest)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(d01CurrentPrefix), c.hasher.Compute(string(identity))...), statement, nil
}

func (p *d01EnrollmentProducer) retainCurrentization(operation *rollbackOperation, context *HeaderTimeContext,
	binding holderCurrentEnrollmentBinding, evidence []byte) error {
	epoch, err := p.context(context)
	if err != nil || len(evidence) == 0 {
		return errD01Enrollment
	}
	_, shard := context.HeaderIdentity()
	if shard != binding.control.Shard {
		return errD01Enrollment
	}
	return operation.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		key, statement, err := p.currentStatement(binding)
		if err != nil {
			return err
		}
		raw, err := p.gate.codec.frameBatch(true, statement, evidence)
		if err != nil {
			return err
		}
		if err = verifyReadOnlyNativeState(p.boundary.stores, func() error {
			return p.evidence.VerifyD01CurrentEffectivity(context, binding.control.clone(), bytes.Clone(statement), bytes.Clone(evidence))
		}, errD01Enrollment); err != nil {
			return err
		}
		_, _, release, err := context.Lease()
		if err != nil {
			return err
		}
		defer release()
		return p.storeUnique(key, raw, epoch)
	})
}

// verifyD01HolderEnrollment is the SP2-26 locality bridge for R38 and R41.
// The actual local gate and producer must share their native storage owner.
// The returned result is only D01 evidence, not a holder clearance, applied
// plane, resource/fee, registration admission or execution permission.
func (g *LocalDependencyGate) verifyD01HolderEnrollment(p *d01EnrollmentProducer, context *HeaderTimeContext,
	binding holderCurrentEnrollmentBinding) error {
	if p == nil || g == nil || p.gate != g {
		return errD01Enrollment
	}
	if _, err := p.context(context); err != nil {
		return err
	}
	_, shard := context.HeaderIdentity()
	if shard != binding.control.Shard {
		return errD01Enrollment
	}
	key, statement, err := p.currentStatement(binding)
	if err != nil {
		return err
	}
	_, raw, err := g.replica(key)
	if err != nil {
		return err
	}
	f, err := g.codec.unframeBatch(true, raw, 2)
	if err != nil || !bytes.Equal(f[0], statement) || len(f[1]) == 0 {
		return errD01Enrollment
	}
	if err = verifyReadOnlyNativeState(p.boundary.stores, func() error {
		return p.evidence.VerifyD01CurrentEffectivity(context, binding.control.clone(), bytes.Clone(statement), bytes.Clone(f[1]))
	}, errD01Enrollment); err != nil {
		return err
	}
	// Re-establish the exact local view after the independent read.
	_, after, err := p.currentStatement(binding)
	if err != nil || !bytes.Equal(after, statement) {
		return errD01Enrollment
	}
	_, retained, err := g.replica(key)
	if err != nil || !bytes.Equal(retained, raw) {
		return errD01Enrollment
	}
	_, err = p.context(context)
	return err
}

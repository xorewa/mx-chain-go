package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/vm"
)

// Synthetic engineering envelope, not an admitted certificate class, new
// appointment, or production policy (O253, O255 and O260). The independent
// owner must authenticate all five facts and the attestor for this exact
// statement. A digest of documentary suitability alone is insufficient.
const d01AssessmentTag = "DRWA/D01/SYNTHETIC_ENROLLMENT_ASSESSMENT/candidate1"

type d01AssessmentMaterial struct {
	statementHash, attestor                                                          []byte
	competentAppointment, roleScope, controllerCustody, mandatoryMembers, keyControl []byte
}

// The native construction owner supplies this read independently of the
// submitted proof. It must resolve actual admitted material, the attestor's
// authority and the human/controller/custody evidence, including any stronger
// mandatory-member condition. No proof field selects a key or policy.
// This contract conveys no authority to install a source.
type d01AssessmentMaterialSource interface {
	ReadAuthenticatedD01Assessment(*HeaderTimeContext, []byte) (d01AssessmentMaterial, error)
	IsInterfaceNil() bool
}

// SP2-22/23 must establish the original canonical transition and evaluated
// parent on the local shard. A retained enrollment or local CEB is not finality.
type d01CurrentizationRequest struct {
	Binding                                    HolderAppliedPlaneBinding
	Scope, EnrollmentHash, Statement, Evidence []byte
}

type d01CanonicalCurrentizationSource interface {
	VerifyCanonicalD01Currentization(*HeaderTimeContext, d01CurrentizationRequest) error
	IsInterfaceNil() bool
}

type d01EnrollmentAssessmentOwner struct {
	reader  *d01EnrollmentProducer
	source  d01AssessmentMaterialSource
	current d01CanonicalCurrentizationSource
}

var _ d01EnrollmentEvidenceOwner = (*d01EnrollmentAssessmentOwner)(nil)

// Construction is local to the original D01 owner. Neither this constructor
// nor the evidence format selects an attestor or a currentization source.
func newD01EnrollmentAssessmentOwner(gate *LocalDependencyGate, time HeaderTimeSource, domain []byte,
	bounds authorityBodyBounds, source d01AssessmentMaterialSource, current d01CanonicalCurrentizationSource) (*d01EnrollmentAssessmentOwner, error) {
	if gate == nil || gate.codec == nil || gate.current == nil || check.IfNil(time) || check.IfNil(source) ||
		time.GetAccountsAdapter() != gate.codec.state.accounts || len(domain) != gate.codec.hasher.Size() {
		return nil, errD01Enrollment
	}
	bodies, err := newAuthorityBodyCodec(gate.codec, bounds)
	if err != nil {
		return nil, err
	}
	return &d01EnrollmentAssessmentOwner{
		reader: &d01EnrollmentProducer{gate: gate, time: time, domain: bytes.Clone(domain), bodies: bodies},
		source: source, current: current,
	}, nil
}

func (o *d01EnrollmentAssessmentOwner) IsInterfaceNil() bool { return o == nil }

// The O199/O255 P2 selection admits only the exact reviewed public pair.
// Other synthetic programmes require their own independently admitted
// material from the source; this function does not borrow the P2 roster.
func matchesD01AssessmentSelection(body *d01EnrollmentBody) bool {
	if string(body.cda.programme) != syntheticC01Programme {
		return true
	}
	return hex.EncodeToString(body.cda.owner) == syntheticC01Owner &&
		hex.EncodeToString(body.cda.id) == syntheticC01CDAID &&
		hex.EncodeToString(body.cda.hash) == syntheticC01CDAHash &&
		hex.EncodeToString(body.fca.id) == syntheticC01FCAID &&
		hex.EncodeToString(body.fca.hash) == syntheticC01FCAHash
}

func (o *d01EnrollmentAssessmentOwner) VerifyD01EnrollmentAssessment(context *HeaderTimeContext, statement, proof []byte) error {
	if o == nil {
		return errD01Enrollment
	}
	if _, err := o.reader.context(context); err != nil {
		return err
	}
	c := o.reader.gate.codec
	fields, err := c.unframeBatch(true, statement, 4)
	if err != nil || !bytes.Equal(fields[0], []byte(d01EnrollmentTag)) {
		return errD01Enrollment
	}
	body, err := o.reader.enrollmentBody(fields[2], fields[3])
	if err != nil || !bytes.Equal(body.statement, statement) || !matchesD01AssessmentSelection(body) {
		return errD01Enrollment
	}
	// The envelope contains only the independently authenticated material
	// commitments and the attestation signature. No submitted key is used.
	p, err := c.unframeBatch(true, proof, 6)
	if err != nil {
		return errD01Enrollment
	}
	material, err := o.source.ReadAuthenticatedD01Assessment(context, bytes.Clone(body.statement))
	if err != nil {
		return errors.Join(errD01Enrollment, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(material.statementHash, c.hasher.Compute(string(body.statement))) {
		return errD01Enrollment
	}
	for i, expected := range [][]byte{material.competentAppointment, material.roleScope, material.controllerCustody,
		material.mandatoryMembers, material.keyControl} {
		if len(expected) != c.hasher.Size() || !bytes.Equal(p[i], expected) {
			return errD01Enrollment
		}
	}
	for _, roster := range []*authorityBody{body.cda, body.fca} {
		for _, member := range roster.members {
			if bytes.Equal(member, material.attestor) {
				return errD01Enrollment
			}
		}
	}
	preimage, err := c.frameBatch(true, []byte(d01AssessmentTag), body.statement, p[0], p[1], p[2], p[3], p[4])
	if err != nil {
		return errD01Enrollment
	}
	key, err := signing.NewKeyGenerator(ed25519.NewEd25519()).PublicKeyFromByteArray(material.attestor)
	if err != nil || (&singlesig.Ed25519Signer{}).Verify(key, c.hasher.Compute(string(preimage)), p[5]) != nil {
		return errD01Enrollment
	}
	_, err = o.reader.context(context)
	return err
}

func (o *d01EnrollmentAssessmentOwner) VerifyD01CurrentEffectivity(context *HeaderTimeContext, binding HolderAppliedPlaneBinding, statement, evidence []byte) error {
	if o == nil || check.IfNil(o.current) {
		return errD01Enrollment
	}
	if _, err := o.reader.context(context); err != nil {
		return err
	}
	c := o.reader.gate.codec
	_, shard := context.HeaderIdentity()
	if shard != binding.Shard || !bytes.Equal(binding.NetworkDomain, o.reader.domain) ||
		len(binding.Predecessor) != c.hasher.Size() || len(binding.PredecessorRoot) != c.hasher.Size() ||
		len(binding.CEBHash) != c.hasher.Size() || len(binding.DependencyHash) != c.hasher.Size() ||
		len(binding.ActivationIntent) != c.hasher.Size() || len(binding.ActivationCommitment) != c.hasher.Size() ||
		len(binding.Token) == 0 || binding.CEBEpoch == 0 ||
		len(evidence) == 0 || len(evidence) > c.maxBytes {
		return errD01Enrollment
	}
	f, err := c.unframeBatch(true, statement, 8)
	if err != nil || !bytes.Equal(f[0], []byte(d01CurrentTag)) ||
		!bytes.Equal(f[3], binding.CEBHash) || !bytes.Equal(f[4], binding.DependencyHash) ||
		!bytes.Equal(f[5], binding.ActivationIntent) || !bytes.Equal(f[6], binding.ActivationCommitment) ||
		len(f[7]) != c.hasher.Size() {
		return errD01Enrollment
	}
	scope, err := c.unframeBatch(true, f[1], 3)
	if err != nil || !bytes.Equal(scope[0], binding.NetworkDomain) || !d01SyntheticProgramme(scope[2]) {
		return errD01Enrollment
	}
	identity, err := c.frameBatch(true, binding.Token, certificateNumber(binding.CEBEpoch))
	if err != nil || !bytes.Equal(f[2], identity) {
		return errD01Enrollment
	}
	body, digest, err := o.reader.readEnrollment(f[1])
	if err != nil || !bytes.Equal(digest, f[7]) {
		return keepNodeLocalFault(err, errD01Enrollment)
	}
	if err = o.VerifyD01EnrollmentAssessment(context, body.statement, body.assessment); err != nil {
		return err
	}
	err = o.current.VerifyCanonicalD01Currentization(context, d01CurrentizationRequest{
		Binding: binding.clone(), Scope: bytes.Clone(f[1]), EnrollmentHash: bytes.Clone(f[7]),
		Statement: bytes.Clone(statement), Evidence: bytes.Clone(evidence),
	})
	if err != nil {
		return err
	}
	_, err = o.reader.context(context)
	return err
}

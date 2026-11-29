package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/vm"
)

// registrationIntentVerifier is the RegistrationVerifier of one bootstrap
// intent call. The three signed proofs of the call are verified by the
// retention itself (verifyBootstrapIntentArgumentsInHeader) against the sets
// in this node's state; what remains for the native owner is the call's
// origin: the caller of the native call is the issuer the intent names, and
// not a contract (Part A L2161: "signed by the issuer/applicant EOA named in
// the intent"). It answers the BOOTSTRAP_INTENT purpose and no other.
type registrationIntentVerifier struct {
	records *registrationRecords
	caller  []byte
}

func (v *registrationIntentVerifier) IsInterfaceNil() bool { return v == nil }

func (v *registrationIntentVerifier) VerifyRegistration(purpose string, intentID, intentHash, intentBody, creationDigest, proof []byte,
	_ HeaderMilliseconds, _ uint32) error {
	if v == nil || purpose != bootstrapAuthorityPurpose || len(creationDigest) != 0 || len(proof) == 0 {
		return errInvalidRegistrationRecord
	}
	intent, err := v.records.decodeBody(intentBody)
	if err != nil {
		return err
	}
	_, hash, id, err := v.records.identity(intent)
	if err != nil || !bytes.Equal(hash, intentHash) || !bytes.Equal(id, intentID) ||
		!bytes.Equal(v.caller, intent.issuer) || core.IsSmartContractAddress(v.caller) {
		return errInvalidRegistrationRecord
	}
	return nil
}

// registrationProofProvider confirms, for each proof of a bootstrap intent
// whose signatures the mechanics have verified, that it is the proof of this
// call and of the authority this node's state names for its purpose: the
// intent, the scope owner, the role of the purpose, the lineage (the version
// reference of the current head the set was read from; none for the proposed
// Program Administration set, which the intent itself selects), and a window
// that holds at the block. It reads nothing and writes nothing.
type registrationProofProvider struct {
	id, digest, owner                    []byte
	admissionRole, independentRole       []byte
	admissionLineage, independentLineage []byte
}

func (p *registrationProofProvider) IsInterfaceNil() bool { return p == nil }

func (p *registrationProofProvider) VerifyBootstrapBinding(b bootstrapProofBinding, id, digest []byte, at HeaderMilliseconds, _ uint32) error {
	if p == nil || !bytes.Equal(id, p.id) || !bytes.Equal(digest, p.digest) || !bytes.Equal(b.owner, p.owner) ||
		len(b.message) == 0 || len(b.signerIndices) == 0 || uint64(at) < b.notBefore || uint64(at) > b.notAfter {
		return errInvalidRegistrationRecord
	}
	role, lineage := []byte(nil), []byte(nil)
	switch string(b.purpose) {
	case bootstrapAdmissionPurpose:
		role, lineage = p.admissionRole, p.admissionLineage
	case bootstrapPAPossessionPurpose:
		role = []byte(registrationPARole)
	case bootstrapAuthorityPurpose:
		role, lineage = p.independentRole, p.independentLineage
	default:
		return errInvalidRegistrationRecord
	}
	if !bytes.Equal(b.role, role) || !bytes.Equal(b.lineage, lineage) {
		return errInvalidRegistrationRecord
	}
	return nil
}

// intent verifies one bootstrap intent call and retains the OPEN intent in
// the lease's operation. It returns the gas units the retention costs. Every
// refusal leaves the store as it was.
func (g *RegistrationIngress) intent(l *registrationNativeLease, input *vmcommon.ContractCallInput) (uint64, error) {
	refuse := func(err error) (uint64, error) {
		if err == nil {
			return 0, ErrRegistrationIngress
		}
		return 0, errors.Join(ErrRegistrationIngress, err)
	}
	if g == nil || g.args.IntentGas == 0 || l == nil || l.candidate == nil || l.candidate.writer == nil || l.candidate.writer.state == nil ||
		l.binding == nil || l.operation == nil || l.context == nil || input == nil || input.Function != vm.DRWABootstrapIntentFunction ||
		input.CallType != vmData.DirectCall || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 || len(input.ESDTTransfers) != 0 ||
		len(input.Arguments) != 2 || len(input.CallerAddr) != len(core.SystemAccountAddress) {
		return refuse(nil)
	}
	domain := bytes.Clone(g.args.Domain())
	if len(domain) == 0 {
		return refuse(nil)
	}
	writer := l.candidate.writer
	accounts := writer.state.accounts
	manager, err := CommittedReservedManager(accounts)
	if err != nil {
		return refuse(err)
	}
	admissions, approvals, err := g.records(l, domain)
	if err != nil {
		return refuse(err)
	}
	encoded := bytes.Clone(input.Arguments[0])
	intent, err := admissions.codec.decodeBody(encoded)
	if err != nil {
		return refuse(err)
	}
	_, digest, id, err := admissions.codec.identity(intent)
	if err != nil {
		return refuse(err)
	}
	// The scope owner the intent's own admission decision names; the heads
	// read below exist only for a scope this node's state holds.
	decision, err := approvals.fields(intent.issuerProgramAdmissionDecision, 6, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	scope, err := approvals.fields(decision[0], 3, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	bodies, err := newAuthorityBodyCodec(approvals.source, authorityBodyBounds{approvals.bounds.bytes, approvals.bounds.fieldBytes,
		approvals.bounds.roleBytes, approvals.bounds.maxMembers})
	if err != nil {
		return refuse(err)
	}
	// An intent names each authority set once (owner decision 79, answer 5:
	// "Refuse duplicates at the intent"): two entries of its proposed-set
	// list with the same set identifier and version are refused here, at the
	// issuer's first transaction. (A registration of such an intent could
	// not form its token's phase - DEFECTS item 36, whose own correction
	// stays for intents stored before this rule.)
	if err = distinctAuthoritySets(admissions.codec, bodies, intent.proposedProgramAuthoritySetBodies); err != nil {
		return refuse(err)
	}
	_, admissionLineage, err := admissions.readAuthorityPurposeHead(l.context, scope[1], intent.programID, registrationAdmissionPurpose,
		g.args.AdmissionRole, bodies)
	if err != nil {
		return refuse(err)
	}
	independent, independentLineage, err := admissions.readAuthorityPurposeHead(l.context, scope[1], intent.programID,
		registrationPurposeIndependent, g.args.IndependentRole, bodies)
	if err != nil {
		return refuse(err)
	}
	owner, err := l.candidate.BindIntent(id, digest, manager, g.args.Marshaller, g.args.Hasher, g.args.RecordBytes)
	if err != nil {
		return refuse(err)
	}
	// One record codec for the retention and for the proofs it verifies.
	owner.records = admissions.codec
	bound, err := owner.WithRegistrationAdmission(l.binding.headers, domain, g.args.EnableEpoch, g.args.Limits,
		&registrationIntentVerifier{records: admissions.codec, caller: bytes.Clone(input.CallerAddr)},
		registrationStateProofs([]byte(registrationPurposeAdmission), []byte(registrationPurposePossession), []byte(registrationPurposeIndependent)))
	if err != nil {
		return refuse(err)
	}
	// The withdrawal binding of every registration admission owner (SP2-31):
	// a withdrawn decision refuses before any other check and before any write.
	if err = bound.WithAdmissionWithdrawal(admissions, approvals, scope[1], g.args.AdmissionRole); err != nil {
		return refuse(err)
	}
	proofs := bootstrapIntentProofInputs{codec: approvals, records: admissions,
		provider: &registrationProofProvider{id: id, digest: digest, owner: bytes.Clone(scope[1]), admissionRole: g.args.AdmissionRole,
			independentRole: g.args.IndependentRole, admissionLineage: admissionLineage, independentLineage: independentLineage},
		admission:       bootstrapAdmissionProofInput{owner: bytes.Clone(scope[1]), admissionRole: g.args.AdmissionRole, independentAuthority: independent.raw},
		independentRole: g.args.IndependentRole, independentLineage: independentLineage}
	// Every check of the retention, read-only, before the journal's first
	// write: a refused intent leaves the lease's operation as it was, so the
	// call ends as an ordinary denial (DEFECTS item 24). The owner's write
	// repeats every check.
	if err = bound.bootstrapIntentRetention(l.context, [][]byte{encoded, bytes.Clone(input.Arguments[1])}, &proofs, false); err != nil {
		return refuse(err)
	}
	if err = bound.retainBootstrapIntentWithProofsOwned(l.operation, l.context, proofs, [][]byte{encoded, bytes.Clone(input.Arguments[1])}); err != nil {
		return refuse(err)
	}
	return g.args.IntentGas, nil
}

// errDuplicateAuthoritySet refuses an intent that names one authority set
// more than once.
var errDuplicateAuthoritySet = errors.New("DRWA bootstrap intent names an authority set more than once")

// distinctAuthoritySets refuses a list of authority-set bodies in which two
// carry the same set identifier and version. The role is NOT part of what
// makes two entries the same set: one set (identifier and version) named
// under two roles is refused by this rule as well. A body that is no
// authority body is refused as the record error it is everywhere else.
func distinctAuthoritySets(records *registrationRecords, bodies *authorityBodyCodec, raws [][]byte) error {
	if records == nil || bodies == nil {
		return errInvalidRegistrationRecord
	}
	seen := make(map[string]struct{}, len(raws))
	for _, raw := range raws {
		set, err := bodies.decode(raw)
		if err != nil {
			return err
		}
		key, err := records.frame(set.id, set.version)
		if err != nil {
			return err
		}
		if _, twice := seen[string(key)]; twice {
			return errDuplicateAuthoritySet
		}
		seen[string(key)] = struct{}{}
	}
	return nil
}

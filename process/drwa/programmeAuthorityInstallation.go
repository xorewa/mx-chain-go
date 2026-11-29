package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
)

// ProgrammeAuthorityInstallFunctionName is the driver operation that installs
// a registered token's programme authority sets. EXPERIMENTAL name: Part B
// allocates none for this bootstrap step.
const ProgrammeAuthorityInstallFunctionName = "DRWAInstallProgramAuthority"

// programmeAuthorityInstallTag is the domain tag of a set's installation
// proof. EXPERIMENTAL format.
const programmeAuthorityInstallTag = "DRWA/PROGRAM_AUTHORITY_INSTALL/candidate1"

// The installed programme authority state of the metachain: one item per set,
// keyed by the set's hash, holding the set's body; and one item per token,
// holding the bundle hash and the hashes of its sets in the intent's order.
const (
	programmeAuthoritySetPrefix   = core.ProtectedKeyPrefix + "DRWA@programAuthority@set@"
	programmeAuthorityTokenPrefix = core.ProtectedKeyPrefix + "DRWA@programAuthority@token@"
)

// ErrProgrammeAuthorityInstallation is returned for an installation or a read
// of installed sets that is refused.
var ErrProgrammeAuthorityInstallation = errors.New("DRWA programme authority installation refused")

// ArgsProgrammeAuthorityInstallation are the parameters of the installation
// owner. None has a default.
type ArgsProgrammeAuthorityInstallation struct {
	Accounts   state.AccountsAdapter
	Marshaller marshal.Marshalizer
	Hasher     hashing.Hasher
	// Time is the evaluated header time of the block in execution.
	Time HeaderTimeSource
	// Domain gives the network domain of the open deployment identity.
	Domain func() []byte
	// Limits is the chain-global retained-record budget (D07).
	Limits                                         RegistrationResourceLimits
	RecordBytes, FieldBytes, RoleBytes, MaxMembers int
	// MaxValidity bounds an installation proof's window; Gas is the work an
	// installation costs. Both are undecided limits and prices: parameters.
	MaxValidity uint64
	Gas         uint64
}

// ProgrammeAuthorityInstallation installs, before activation, the exact
// programme authority sets a registered token's consumed Bootstrap Intent
// binds, into metachain authority state (Part A L2347-2351: "native bootstrap
// also installs the exact program authority-set versions/hashes bound by the
// Bootstrap Intent into metachain protocol-system authority state. Each
// installed set requires the already-approved intent binding and, for newly
// introduced program sets, a threshold proof from that set; no authority set
// may be swapped for another hash after token creation … Activation uses only
// these canonical-final installed sets").
//
//   - The sets are the intent's, all of them, in the intent's order; nothing
//     of the call selects, adds, drops or replaces one.
//   - A set whose hash is not yet installed is newly introduced: it must come
//     with a proof signed by a threshold of its own members over the token,
//     the intent and the set. A set already installed (by another token of
//     the programme) must come without one.
//   - A token's sets are installed once and never changed.
//
// It is a separate bootstrap step after registration, not part of the
// registration transaction: Step 2's atomic set (L2195-2218, Part B L387)
// does not contain it, and Step 3 names it "before activation". Anyone may
// submit it; the authority is the intent binding and the sets' own proofs.
type ProgrammeAuthorityInstallation struct {
	args  ArgsProgrammeAuthorityInstallation
	codec *registrationRecords
}

// NewProgrammeAuthorityInstallation creates the owner. It reads no state.
func NewProgrammeAuthorityInstallation(args ArgsProgrammeAuthorityInstallation) (*ProgrammeAuthorityInstallation, error) {
	if check.IfNil(args.Time) || args.Domain == nil || args.Limits.Records == 0 || args.Limits.RetainedBytes == 0 ||
		args.Limits.NewRecordsPerEpoch == 0 || args.FieldBytes <= 0 || args.RoleBytes <= 0 || args.MaxMembers <= 0 ||
		args.MaxValidity == 0 || args.Gas == 0 {
		return nil, ErrProgrammeAuthorityInstallation
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrProgrammeAuthorityInstallation, err)
	}
	if args.Time.GetAccountsAdapter() != codec.state.accounts {
		return nil, ErrProgrammeAuthorityInstallation
	}
	return &ProgrammeAuthorityInstallation{args: args, codec: codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (p *ProgrammeAuthorityInstallation) IsInterfaceNil() bool { return p == nil }

func programmeAuthorityBodies(codec *registrationRecords, fieldBytes, roleBytes, maxMembers int) (*authorityBodyCodec, error) {
	return newAuthorityBodyCodec(codec, authorityBodyBounds{codec.maxBytes, fieldBytes, roleBytes, maxMembers})
}

// ProgrammeAuthorityInstallMessage is the message a newly introduced set
// signs for its installation: the tag, the network domain, the token, the
// intent's identifier and digest, the set's role, identifier, version and
// hash, and the proof's window. EXPERIMENTAL format.
func programmeAuthorityInstallMessage(codec *registrationRecords, domain, token, intentID, intentDigest []byte, set *authorityBody,
	notBefore, notAfter uint64) ([]byte, error) {
	return codec.frame([]byte(programmeAuthorityInstallTag), domain, token, intentID, intentDigest, set.role, set.id, set.version, set.hash,
		binary.BigEndian.AppendUint64(nil, notBefore), binary.BigEndian.AppendUint64(nil, notAfter))
}

// Install installs the sets of tokenID's consumed intent. proofs has one
// entry per set in the intent's order: the proof envelope of a newly
// introduced set, an empty entry for a set already installed. available is
// the gas the call has; the gas left is returned. A refusal writes nothing.
func (p *ProgrammeAuthorityInstallation) Install(tokenID []byte, proofs [][]byte, available uint64) (uint64, error) {
	refuse := func(err error) (uint64, error) {
		if err == nil {
			return 0, ErrProgrammeAuthorityInstallation
		}
		return 0, errors.Join(ErrProgrammeAuthorityInstallation, err)
	}
	if p == nil || available < p.args.Gas || !vmcommon.ValidateToken(tokenID) {
		return refuse(nil)
	}
	domain := bytes.Clone(p.args.Domain())
	if len(domain) == 0 {
		return refuse(nil)
	}
	context, err := p.args.Time.EvaluatedHeaderTimeContext()
	if err != nil {
		return refuse(err)
	}
	at, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return refuse(err)
	}
	intent, _, err := p.codec.registeredToken(tokenID)
	if err != nil || intent == nil || intent.status != "CONSUMED" || !bytes.Equal(intent.tokenID, tokenID) ||
		!bytes.Equal(intent.body.networkDomain, domain) {
		return refuse(err)
	}
	_, digest, id, err := p.codec.identity(intent.body)
	if err != nil || !bytes.Equal(digest, intent.digest) {
		return refuse(err)
	}
	account, err := p.codec.state.systemAccount()
	if err != nil {
		return refuse(err)
	}
	tokenKey := append([]byte(programmeAuthorityTokenPrefix), tokenID...)
	installed, _, err := account.RetrieveValue(tokenKey)
	if err != nil || len(installed) != 0 {
		// Installed once; never changed, never repeated.
		return refuse(err)
	}
	bodies, err := programmeAuthorityBodies(p.codec, p.args.FieldBytes, p.args.RoleBytes, p.args.MaxMembers)
	if err != nil {
		return refuse(err)
	}
	approvals, err := newRegistrationApprovalCodec(p.codec, registrationApprovalBounds{bytes: p.codec.maxBytes, fieldBytes: p.args.FieldBytes,
		roleBytes: p.args.RoleBytes, familyBytes: p.args.RoleBytes, maxMembers: p.args.MaxMembers, maxValidity: p.args.MaxValidity})
	if err != nil {
		return refuse(err)
	}
	references, err := bootstrapAuthorityReferences(bodies, intent.body)
	if err != nil {
		return refuse(err)
	}
	bundle, err := LocalDependencyCommitment(p.codec.hasher, references)
	if err != nil {
		return refuse(err)
	}
	raws := intent.body.proposedProgramAuthoritySetBodies
	if len(proofs) != len(raws) {
		return refuse(nil)
	}
	var writes []scopedAdmissionWrite
	hashes := make([][]byte, len(raws))
	introduced := map[string]struct{}{}
	for i, raw := range raws {
		set, decodeErr := bodies.decode(raw)
		if decodeErr != nil {
			return refuse(decodeErr)
		}
		hashes[i] = set.hash
		setKey := append([]byte(programmeAuthoritySetPrefix), set.hash...)
		existing, _, readErr := account.RetrieveValue(setKey)
		if readErr != nil {
			return refuse(readErr)
		}
		_, twice := introduced[string(set.hash)]
		if len(existing) != 0 || twice {
			// Not newly introduced: the installed body is this body, and no
			// proof accompanies it.
			if (len(existing) != 0 && !bytes.Equal(existing, raw)) || len(proofs[i]) != 0 {
				return refuse(nil)
			}
			continue
		}
		envelope, proofErr := approvals.fields(proofs[i], 3, approvals.bounds.bytes)
		if proofErr != nil {
			return refuse(proofErr)
		}
		signed, proofErr := approvals.fields(envelope[0], 11, approvals.bounds.bytes)
		if proofErr != nil || len(signed[9]) != 8 || len(signed[10]) != 8 {
			return refuse(proofErr)
		}
		notBefore, notAfter := binary.BigEndian.Uint64(signed[9]), binary.BigEndian.Uint64(signed[10])
		if notBefore > notAfter || uint64(at) < notBefore || uint64(at) > notAfter || notAfter-notBefore > p.args.MaxValidity {
			return refuse(nil)
		}
		message, proofErr := programmeAuthorityInstallMessage(p.codec, domain, tokenID, id, digest, set, notBefore, notAfter)
		if proofErr != nil || !bytes.Equal(message, envelope[0]) {
			return refuse(proofErr)
		}
		if _, proofErr = approvals.verifyAuthorityEnvelopeSignatures(envelope, set); proofErr != nil {
			return refuse(proofErr)
		}
		introduced[string(set.hash)] = struct{}{}
		writes = append(writes, scopedAdmissionWrite{setKey, bytes.Clone(raw)})
	}
	list, err := p.codec.frame(hashes...)
	if err != nil {
		return refuse(err)
	}
	record, err := p.codec.frame(bundle, list)
	if err != nil {
		return refuse(err)
	}
	writes = append(writes, scopedAdmissionWrite{tokenKey, record})
	budget := &scopedAdmissionRecords{codec: p.codec, limits: scopedAdmissionLimits{recordBytes: p.codec.maxBytes,
		records: p.args.Limits.Records, retainedBytes: p.args.Limits.RetainedBytes, newRecordsPerEpoch: p.args.Limits.NewRecordsPerEpoch}}
	if err = budget.retain(account, epoch, writes...); err != nil {
		return refuse(err)
	}
	return available - p.args.Gas, nil
}

// InstalledProgrammeAuthoritySets returns the programme authority sets
// installed for a token in metachain authority state: the bodies and their
// hashes in the intent's order, and the bundle hash (the dependency
// commitment over one reference per set, bootstrapAuthorityReferences). It is
// what activation reads; it never reads the intent. A token without an
// installation is an error, never an empty list; every body is checked
// against its hash and the bundle is recomputed.
func InstalledProgrammeAuthoritySets(accounts state.AccountsAdapter, marshaller marshal.Marshalizer, hasher hashing.Hasher,
	recordBytes, fieldBytes, roleBytes, maxMembers int, tokenID []byte) (bodies, hashes [][]byte, bundle []byte, err error) {
	refuse := func(cause error) ([][]byte, [][]byte, []byte, error) {
		if cause == nil {
			return nil, nil, nil, ErrProgrammeAuthorityInstallation
		}
		return nil, nil, nil, errors.Join(ErrProgrammeAuthorityInstallation, cause)
	}
	codec, err := newRegistrationRecords(accounts, marshaller, hasher, recordBytes)
	if err != nil || !vmcommon.ValidateToken(tokenID) {
		return refuse(err)
	}
	decoder, err := programmeAuthorityBodies(codec, fieldBytes, roleBytes, maxMembers)
	if err != nil {
		return refuse(err)
	}
	account, err := codec.state.systemAccount()
	if err != nil {
		return refuse(err)
	}
	record, _, err := account.RetrieveValue(append([]byte(programmeAuthorityTokenPrefix), tokenID...))
	if err != nil || len(record) == 0 {
		return refuse(err)
	}
	fields, err := codec.unframe(record, 2)
	if err != nil || len(fields[0]) != hasher.Size() {
		return refuse(err)
	}
	hashes, err = registrationBoundedFields(codec, fields[1], 1, codec.maxBytes/2, hasher.Size())
	if err != nil {
		return refuse(err)
	}
	references := make([]LocalDependencyReference, len(hashes))
	bodies = make([][]byte, len(hashes))
	for i, hash := range hashes {
		raw, _, readErr := account.RetrieveValue(append([]byte(programmeAuthoritySetPrefix), hash...))
		if readErr != nil || len(raw) == 0 {
			return refuse(readErr)
		}
		set, decodeErr := decoder.decode(raw)
		if decodeErr != nil || !bytes.Equal(set.hash, hash) {
			return refuse(decodeErr)
		}
		bodies[i] = bytes.Clone(raw)
		references[i] = LocalDependencyReference{Kind: append([]byte(cebAuthorityKind), set.role...), ID: bytes.Clone(set.id),
			Version: bytes.Clone(set.version), Hash: bytes.Clone(set.hash)}
	}
	bundle, err = LocalDependencyCommitment(hasher, references)
	if err != nil || !bytes.Equal(bundle, fields[0]) {
		return refuse(err)
	}
	return bodies, hashes, bundle, nil
}

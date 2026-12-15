package drwa

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Protected recovery admission (D03, A1544-1566; archived ledger line 31;
// owner decision entry 43). EXPERIMENTAL framing; synthetic qualification
// policy only, as the role rows it applies.
//
// The protected part of a token's ActiveGovernedActionSet is entered only by a
// programme-recovery proposal that carries two certificates over the exact
// action: the proposal of the row's proposer role, and the admission of the
// row's independent, pre-established role, which is neither the proposer nor a
// target. Admission occupies one protected slot and nothing else: it is not an
// execution approval, changes no binding and removes nothing. The execution
// floor is checked separately at authorization, with other certificates.
//
// Supported shape (entry 43, D7, initial): flat except for the exact entry 243 dependency. One live protected proposal
// per target role of a token, and no recovery whose signing roles are the
// target of another live recovery of that token, or the reverse.
//
// Not here: start, arm, drive and effects of a recovery (the recovery consumer,
// SP2-55); the real claim evidence; funding of carriers (SP2-79); any number.
type protectedAdmissionPolicy struct {
	// classes are the action classes of programme recovery, named by the
	// constructing owner. Each must be a token-subject class of the subject
	// table (owner decision entry 50, B11). No other class can be protected
	// (entry 43, D6).
	classes [][]byte
	// scopes gives the programme scope of a token from native state. The
	// roles of a recovery are programme-scoped (A1338); the subject and the
	// counter are the token's.
	scopes protectedProgrammeScopes
	reader scopedAuthorityReader
	limits scopedAuthorityLimits
	// retainedBytes bounds the state all live protected entries of one token
	// retain. It is a share ordinary work cannot use (D9); the value is the
	// constructing profile's, none is selected here.
	retainedBytes uint64
}

// protectedProgrammeScopes is the native owner's knowledge of which programme
// a regulated token belongs to. There is no default.
type protectedProgrammeScopes interface {
	ProgrammeScope(token []byte) ([]byte, error)
	IsInterfaceNil() bool
}

type protectedAdmissionHost struct {
	scopes        protectedProgrammeScopes
	inner         governedActionHost
	records       *governedActionRecords
	classes       map[string]struct{}
	reader        scopedAuthorityReader
	limits        scopedAuthorityLimits
	retainedBytes uint64
}

// newProtectedGovernedActionRecords is the construction for the native
// metachain owner: the one aggregate with its ordinary and protected parts,
// the closed subject table, and protected admission in front of the class
// owner's host. The private producer lease constructs it only from attached
// inputs on the original candidate boundary.
func newProtectedGovernedActionRecords(accounts state.AccountsAdapter, boundary *RollbackContainment,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, maxBytes int, domain []byte,
	total, ordinary, protected uint64, classHost governedActionHost, timeSource HeaderTimeSource,
	subjects map[string]governedClassSubject, policy protectedAdmissionPolicy) (*governedActionRecords, error) {
	if check.IfNil(classHost) || check.IfNil(policy.reader) || check.IfNil(policy.scopes) || len(policy.classes) == 0 || policy.retainedBytes == 0 ||
		policy.limits.members == 0 || policy.limits.proofs == 0 || policy.limits.bytes == 0 || policy.limits.lifetime == 0 {
		return nil, errGovernedActionRecord
	}
	h := &protectedAdmissionHost{scopes: policy.scopes, inner: classHost, classes: make(map[string]struct{}, len(policy.classes)),
		reader: policy.reader, limits: policy.limits, retainedBytes: policy.retainedBytes}
	for _, class := range policy.classes {
		subject, known := subjects[string(class)]
		if _, repeated := h.classes[string(class)]; repeated || !known ||
			subject.kind != governedSubjectToken {
			return nil, errGovernedActionRecord
		}
		h.classes[string(class)] = struct{}{}
	}
	g, err := newGovernedActionRecordsWithSubjects(accounts, boundary, marshaller, hasher, maxBytes, domain,
		total, ordinary, protected, h, timeSource, subjects)
	if err != nil {
		return nil, err
	}
	h.records = g
	return g, nil
}

func (h *protectedAdmissionHost) IsInterfaceNil() bool { return h == nil }

func (h *protectedAdmissionHost) Initialize(identity, token []byte) error {
	return h.inner.Initialize(identity, token)
}

// Proposal is the path without admission evidence.
func (h *protectedAdmissionHost) Proposal(envelope []byte, retainedBytes uint64) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	return h.proposal(nil, nil, envelope, retainedBytes, nil)
}

func (h *protectedAdmissionHost) ProposalAdmitted(id, digest, envelope []byte, retainedBytes uint64, admission []byte) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	return h.proposal(id, digest, envelope, retainedBytes, admission)
}

type protectedRecoveryBody struct {
	subject, token, class []byte
	parent                []byte
	targets               []string
	// roles is every role the targets' row can make sign.
	roles map[string]bool
}

// recovery decodes the parts of an action envelope this host binds. The
// second result is false for every class that is not a recovery class.
func (h *protectedAdmissionHost) recovery(envelope []byte) (protectedRecoveryBody, bool, error) {
	g := h.records
	e, err := g.codec.unframe(envelope, 10)
	if err != nil {
		return protectedRecoveryBody{}, false, errGovernedActionRecord
	}
	if _, protected := h.classes[string(e[2])]; !protected {
		return protectedRecoveryBody{}, false, nil
	}
	if len(e[1]) == 0 || len(e[3]) == 0 {
		return protectedRecoveryBody{}, true, errGovernedActionRecord
	}
	// The body of a recovery names its exact target roles first; the counter
	// stays with the programme subject and the class (A1499).
	body, err := registrationBoundedFields(g.codec, e[8], 2, 3, g.codec.maxBytes)
	if err != nil || len(body[1]) == 0 {
		return protectedRecoveryBody{}, true, errGovernedActionRecord
	}
	var parent []byte
	if len(body) == 3 {
		if len(body[2]) != g.codec.hasher.Size() {
			return protectedRecoveryBody{}, true, errGovernedActionRecord
		}
		parent = body[2]
	}
	roles, err := registrationBoundedFields(g.codec, body[0], 1, 2, g.codec.maxBytes)
	if err != nil {
		return protectedRecoveryBody{}, true, errGovernedActionRecord
	}
	targets := make([]string, len(roles))
	for i, role := range roles {
		targets[i] = string(role)
		if len(role) == 0 || i > 0 && targets[i-1] >= targets[i] {
			return protectedRecoveryBody{}, true, errGovernedActionRecord
		}
	}
	// A body whose targets have no row is no recovery this host can admit.
	signers, err := recoveryRoles(targets)
	if err != nil {
		return protectedRecoveryBody{}, true, err
	}
	return protectedRecoveryBody{subject: e[1], token: e[3], class: e[2], parent: parent, targets: targets, roles: signers}, true, nil
}

// recoveryRoles is every role a row can make sign, whatever its impact class.
func recoveryRoles(targets []string) (map[string]bool, error) {
	row, err := scopedRecoveryRowFor(targets, true)
	if err != nil {
		return nil, errGovernedActionRecord
	}
	roles := map[string]bool{row.proposer: true, row.admission: true}
	for _, role := range row.execution {
		roles[role] = true
	}
	return roles, nil
}

func (h *protectedAdmissionHost) proposal(id, digest, envelope []byte, retainedBytes uint64, admission []byte) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	refused := func(err error) (HeaderMilliseconds, HeaderMilliseconds, bool, error) { return 0, 0, false, err }
	if h.records == nil {
		return refused(errGovernedActionRecord)
	}
	body, recovery, err := h.recovery(envelope)
	if err != nil {
		return refused(err)
	}
	if !recovery {
		// Ordinary work. It cannot be labelled protected by its proposer, by
		// evidence, or by its class owner.
		if len(admission) != 0 {
			return refused(errGovernedActionRecord)
		}
		minimum, maximum, protected, err := h.inner.Proposal(envelope, retainedBytes)
		if err != nil || protected {
			return refused(firstError(err, errGovernedActionRecord))
		}
		return minimum, maximum, false, nil
	}
	if len(id) == 0 || len(digest) == 0 || len(admission) == 0 {
		return refused(errGovernedActionRecord)
	}
	if len(body.parent) != 0 {
		err = h.checkRecoveryDependency(body, id, digest, envelope, false, retainedBytes)
	} else {
		err = h.flat(body, envelope, digest, retainedBytes)
	}
	if err != nil {
		return refused(err)
	}
	evidence, err := h.records.codec.unframe(admission, 2)
	if err != nil {
		return refused(errGovernedActionRecord)
	}
	// The proposer's own proposal certificate, then the independent admission.
	if err = h.verify(scopedProgrammeRecovery, scopedPropose, id, digest, body, [][]byte{evidence[0]},
		func(row scopedRecoveryRow) []scopedAuthorityRequirement {
			return []scopedAuthorityRequirement{{row.proposer, "proposal", scopedCurrent}}
		}); err != nil {
		return refused(err)
	}
	if err = h.verify(scopedProtectedAdmission, scopedDirect, id, digest, body, [][]byte{evidence[1]},
		func(row scopedRecoveryRow) []scopedAuthorityRequirement {
			return []scopedAuthorityRequirement{{row.admission, "admission", scopedCurrent}}
		}); err != nil {
		return refused(err)
	}
	// The class owner still fixes the timelock window and its own conditions,
	// and must itself hold the class to be a protected one.
	minimum, maximum, protected, err := h.inner.Proposal(envelope, retainedBytes)
	if err != nil || !protected {
		return refused(firstError(err, errGovernedActionRecord))
	}
	return minimum, maximum, true, nil
}

func firstError(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// flat applies the supported shape and the protected state share to the live
// protected entries of the token. They are read from the one aggregate; no
// second count exists.
func (h *protectedAdmissionHost) flat(body protectedRecoveryBody, envelope, digest []byte, retainedBytes uint64) error {
	g := h.records
	occupancy, err := g.liveTokenActions(body.token)
	if err != nil {
		return err
	}
	members := occupancy.members
	// Reserve the largest live record representation at admission, so
	// later ordinary authorization/start can use its reserved state. The
	// incoming measurement already includes the proposed record and its
	// aggregate contribution, as supplied by governedActionRecords.
	growth, err := protectedLiveRecordGrowth(g.codec, envelope, digest, "PROPOSED")
	if err != nil || !protectedReservationFits(retainedBytes, growth, h.retainedBytes) {
		return firstError(err, errGovernedActionRecord)
	}
	used := retainedBytes + growth
	for _, member := range members {
		if !member.protected {
			continue
		}
		live, liveKey, liveValue, err := g.load(member.id)
		if err != nil {
			return err
		}
		growth, err := protectedLiveRecordGrowth(g.codec, live.envelope, live.digest, live.status)
		if err != nil {
			return err
		}
		// Check each addition against the available bounded share. Retain
		// the complete live reservation even when the record is still in
		// its smaller proposal representation.
		for _, item := range []uint64{uint64(len(liveKey)), uint64(len(liveValue)), growth} {
			if !protectedReservationFits(used, item, h.retainedBytes) {
				return errGovernedActionRecord
			}
			used += item
		}
		other, recovery, err := h.recovery(live.envelope)
		if err != nil || !recovery {
			return errGovernedActionRecord
		}
		for _, target := range body.targets {
			if other.roles[target] || slices.Contains(other.targets, target) {
				return errGovernedActionRecord
			}
		}
		for _, target := range other.targets {
			if body.roles[target] {
				return errGovernedActionRecord
			}
		}
	}
	return nil
}

// protectedReservationFits is checked arithmetic for the live protected
// share, independent of authorization or admission eligibility.
func protectedReservationFits(used, additional, limit uint64) bool {
	return used <= limit && additional <= limit-used
}

// protectedLiveRecordGrowth measures the room between a live record's
// current representation and the widest live phase, using the same native
// encoder as the governed-action writer. Terminal history is accounted for
// separately; this does not authorize its removal or change any status.
func protectedLiveRecordGrowth(codec *registrationRecords, envelope, digest []byte, status string) (uint64, error) {
	switch status {
	case "PROPOSED", "EXECUTABLE", "IN_PROGRESS":
	default:
		return 0, errGovernedActionRecord
	}
	current, err := codec.frame(envelope, digest, []byte(status), []byte{1}, make([]byte, 8), make([]byte, 8), nil)
	if err != nil {
		return 0, err
	}
	widest, err := codec.frame(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil)
	if err != nil {
		return 0, err
	}
	return uint64(len(widest) - len(current)), nil
}

// protectedViewReader hands the authority check the one view this host read.
type protectedViewReader struct{ view scopedAuthorityView }

func (r *protectedViewReader) ReadScopedAuthority(scopedAuthorityRequest) (scopedAuthorityView, error) {
	return r.view, nil
}
func (r *protectedViewReader) IsInterfaceNil() bool { return r == nil }

// verify checks the certificates of one use and phase of the recovery of the
// body's exact targets. The native view must state those same targets as lost;
// the row follows from them and from nothing the requester supplies.
func (h *protectedAdmissionHost) verify(use scopedAuthorityUse, phase scopedAuthorityPhase, id, digest []byte,
	body protectedRecoveryBody, raw [][]byte, required func(scopedRecoveryRow) []scopedAuthorityRequirement) error {
	g := h.records
	context, err := g.timeSource.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	// The programme the token belongs to, from native state: the roles that
	// propose, admit and execute a recovery are that programme's.
	scope, err := h.scopes.ProgrammeScope(bytes.Clone(body.token))
	if err != nil {
		return err
	}
	if len(scope) == 0 {
		return errGovernedActionRecord
	}
	request := scopedAuthorityRequest{use: use, phase: phase, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: g.domain, scope: scope, subject: body.subject, action: id, owner: id, digest: digest}
	view, err := h.reader.ReadScopedAuthority(request.clone())
	if err != nil {
		return err
	}
	if len(view.lostRoles) != len(body.targets) {
		return errGovernedActionRecord
	}
	for i, role := range view.lostRoles {
		if role != body.targets[i] {
			return errGovernedActionRecord
		}
	}
	row, err := scopedRecoveryRowFor(view.lostRoles, view.highImpact)
	if err != nil {
		return err
	}
	wants := required(row)
	if len(body.parent) != 0 {
		if err = h.dependencyAuthorityIndependent(body, view, row); err != nil {
			return err
		}
	}
	if len(raw) != len(wants) {
		return errGovernedActionRecord
	}
	proofs := make([]scopedAuthorityProof, len(wants))
	for i, want := range wants {
		if proofs[i], err = h.proof(raw[i], want); err != nil {
			return err
		}
	}
	return verifyScopedAuthorityAt(context, g.codec, &protectedViewReader{view}, request, proofs, h.limits)
}

// proof decodes one certificate: set identifier, set hash, set version,
// validity window, signer indices and signatures. Role, kind and source are
// never read from the wire.
func (h *protectedAdmissionHost) proof(raw []byte, want scopedAuthorityRequirement) (scopedAuthorityProof, error) {
	p, err := decodeScopedAuthorityProof(h.records.codec, h.limits, raw, want)
	if err != nil {
		return scopedAuthorityProof{}, errGovernedActionRecord
	}
	return p, nil
}

// decodeScopedAuthorityProof is the one wire form of a certificate of the
// scoped authority check: frame(set id, set hash, set version, not before,
// until, frame(signer indices), frame(signatures)).
func decodeScopedAuthorityProof(c *registrationRecords, limits scopedAuthorityLimits, raw []byte, want scopedAuthorityRequirement) (scopedAuthorityProof, error) {
	f, err := c.unframe(raw, 7)
	if err != nil || len(f[0]) == 0 || len(f[1]) == 0 || len(f[2]) != 8 || len(f[3]) != 8 || len(f[4]) != 8 {
		return scopedAuthorityProof{}, errInvalidAuthoritySignatures
	}
	limit := int(min(limits.members, uint64(c.maxBytes)))
	indices, err := registrationBoundedFields(c, f[5], 1, limit, c.maxBytes)
	if err != nil {
		return scopedAuthorityProof{}, errInvalidAuthoritySignatures
	}
	signatures, err := registrationBoundedFields(c, f[6], 1, limit, c.maxBytes)
	if err != nil || len(signatures) != len(indices) {
		return scopedAuthorityProof{}, errInvalidAuthoritySignatures
	}
	p := scopedAuthorityProof{requirement: want, id: f[0], hash: f[1], version: binary.BigEndian.Uint64(f[2]),
		notBefore: HeaderMilliseconds(binary.BigEndian.Uint64(f[3])), until: HeaderMilliseconds(binary.BigEndian.Uint64(f[4])),
		indices: make([]uint64, len(indices)), signatures: signatures}
	for i, index := range indices {
		if len(index) != 8 {
			return scopedAuthorityProof{}, errInvalidAuthoritySignatures
		}
		p.indices[i] = binary.BigEndian.Uint64(index)
	}
	return p, nil
}

// Authorize checks the execution floor of a recovery before its class owner
// is asked. An admission certificate is of another use and kind and cannot
// stand in any of these slots.
func (h *protectedAdmissionHost) Authorize(id, digest, envelope, certificates []byte) error {
	if h.records == nil {
		return errGovernedActionRecord
	}
	body, recovery, err := h.recovery(envelope)
	if err != nil {
		return err
	}
	if recovery {
		if len(body.parent) != 0 {
			if err = h.checkRecoveryDependency(body, id, digest, envelope, true, 0); err != nil {
				return err
			}
		}
		raw, err := registrationBoundedFields(h.records.codec, certificates, 1, 4, h.records.codec.maxBytes)
		if err != nil {
			return errGovernedActionRecord
		}
		if err = h.verify(scopedProgrammeRecovery, scopedAuthorize, id, digest, body, raw,
			func(row scopedRecoveryRow) []scopedAuthorityRequirement {
				wants := make([]scopedAuthorityRequirement, len(row.execution))
				for i, role := range row.execution {
					wants[i] = scopedAuthorityRequirement{role, "recovery", scopedCurrent}
				}
				return wants
			}); err != nil {
			return err
		}
	}
	return h.inner.Authorize(id, digest, envelope, certificates)
}

// Start, the first effect and cleanup of every class stay with its owner.
func (h *protectedAdmissionHost) Start(id, digest, envelope, certificates []byte) (bool, HeaderMilliseconds, error) {
	if h.records == nil {
		return false, 0, errGovernedActionRecord
	}
	body, recovery, err := h.recovery(envelope)
	if err != nil {
		return false, 0, err
	}
	if recovery && len(body.parent) != 0 {
		// Re-check the independently authorized dependent action at start.
		// This still delegates all class effects to the existing owner.
		if err = h.Authorize(id, digest, envelope, certificates); err != nil {
			return false, 0, err
		}
	}
	return h.inner.Start(id, digest, envelope, certificates)
}

func (h *protectedAdmissionHost) ApplyStart(id, digest, envelope []byte, arm bool, expiry HeaderMilliseconds) (*vmcommon.VMOutput, error) {
	return h.inner.ApplyStart(id, digest, envelope, arm, expiry)
}

func (h *protectedAdmissionHost) Cleanup(id, envelope []byte, status, reason string, evidence []byte) error {
	return h.inner.Cleanup(id, envelope, status, reason, evidence)
}

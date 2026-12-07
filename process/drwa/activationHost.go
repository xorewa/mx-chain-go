package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/config"
)

// activationRoles names, as the registration's roles do, the two roles whose
// current sets this node reads from its own state: the programme scope's
// admission authority and its independent approver. Their assignment is the
// D01 constitution's ("Exact replacement roles remain OPEN", Part A L2407);
// they are parameters.
type activationRoles struct{ admission, independent []byte }

// activationSlots are the certificates of an activation, in the order of the
// call's certificate frame (EXPERIMENTAL; evidence ACTIVATION_ENDPOINT.md):
// the fresh admission attestation (Part A L2391-2392), the Program
// Administration approval (L2404-2406), the independent scoped activation
// coapproval (L1363), and, for a high-impact genesis CEB, the additional
// independent approval (L1363, L2406). The plan row is SP2-27's.
var activationSlots = [...]scopedAuthorityRequirement{
	{scopedIPAA, "admission", scopedCurrent},
	{scopedPA, "approval", scopedProposed},
	{scopedPR, "approval", scopedCurrent},
	{scopedATA, "approval", scopedCurrent},
}

// activationCallHost is the activationHost of a node. It verifies, from the
// node's own state and the call's bytes only:
//   - the genesis CEB: a body of the one format, epoch 1, of this token, of the
//     intent's family, pinning exactly the programme authority sets installed
//     for the token in metachain authority state (its bundle hash is theirs);
//   - the token's state: Activation BootstrapDeny under this intent, the intent
//     CONSUMED;
//   - the plane: the genesis NORMAL record;
//   - the certificate frame through the scoped authority check, with the sets
//     read from this node's state — the scope's admission and independent
//     heads and the installed Program Administration set — never from the
//     caller and never from the intent's body as such;
//   - the class list genesis committed, from which it returns the counters of
//     the token-subject classes.
//
// The closure-plan equality, the readiness phase, the current admission and
// the atomic write are activationRecords'. It reads only.
type activationCallHost struct {
	approvals   *registrationApprovalCodec
	admissions  *scopedAdmissionRecords
	source      HeaderTimeSource
	coordinator vmcommon.Coordinator
	roles       activationRoles
	classes     []config.DRWAActionClass
	limits      scopedAuthorityLimits
	// synthetic is the explicit classification of this node's configuration
	// as a synthetic qualification configuration. Only then is the rule of
	// cebHighImpact used (owner decision 61, H-1: "restricted to explicitly
	// classified synthetic configurations"); otherwise a genesis CEB with a
	// high-impact capability is refused.
	synthetic bool
}

func newActivationCallHost(approvals *registrationApprovalCodec, admissions *scopedAdmissionRecords, source HeaderTimeSource, coordinator vmcommon.Coordinator,
	roles activationRoles, classes []config.DRWAActionClass, limits scopedAuthorityLimits, synthetic bool) (*activationCallHost, error) {
	if approvals == nil || approvals.source == nil || approvals.codec == nil || admissions == nil || admissions.codec != approvals.source ||
		check.IfNil(source) || check.IfNil(coordinator) || coordinator.SelfId() != core.MetachainShardId ||
		coordinator.NumberOfShards() == 0 || len(roles.admission) == 0 || len(roles.independent) == 0 || bytes.Equal(roles.admission, roles.independent) ||
		limits.members == 0 || limits.proofs < uint64(len(activationSlots)) || limits.bytes == 0 || limits.lifetime == 0 {
		return nil, errActivationRecord
	}
	// The list must be one genesis could have committed.
	if _, err := encodeActionClasses(approvals.codec, classes); err != nil {
		return nil, err
	}
	return &activationCallHost{approvals: approvals, admissions: admissions, source: source, coordinator: coordinator,
		roles:   activationRoles{bytes.Clone(roles.admission), bytes.Clone(roles.independent)},
		classes: append([]config.DRWAActionClass(nil), classes...), limits: limits, synthetic: synthetic}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (h *activationCallHost) IsInterfaceNil() bool { return h == nil }

// cebHighImpact says whether a genesis CEB has a high-impact capability, which
// needs the additional independent approval. SYNTHETIC rule (owner decision
// 61, H-1 A conditionally): the CEB enables administrative transfer exactly
// when its administrative-transfer purpose-class table is not empty (Part A
// L2406, L2579). The classification of every other high-impact capability is
// open; this rule sees none of them.
func cebHighImpact(b *cebBody) bool { return len(b.administrativeTransferTable) != 0 }

// activationPlane reads the plane state (owner decision 61, H-2 A): the plane
// is NORMAL exactly while the record the metachain genesis
// wrote has its genesis NORMAL form; nothing in the product changes it yet.
func (h *activationCallHost) activationPlane() (string, error) {
	account, err := h.approvals.source.state.systemAccount()
	if err != nil {
		return "", err
	}
	plane, _, err := account.RetrieveValue([]byte(genesisPlaneKey))
	if err != nil {
		return "", err
	}
	if len(plane) != 46 || !bytes.Equal(plane[:14], append([]byte("NORMAL"), make([]byte, 8)...)) {
		return "", errActivationRecord
	}
	return "NORMAL", nil
}

// activationSet is a decoded authority body as the scoped check takes it. The
// body codec has already fixed the widths of both versions.
// installedSets returns the programme authority sets installed for the token
// in metachain authority state, decoded, with their bundle hash. It is the
// host's one read of programme sets. A token without an installation is
// refused.
func (h *activationCallHost) installedSets(token []byte) ([]*authorityBody, []byte, error) {
	c := h.approvals
	raw, hashes, bundle, err := InstalledProgrammeAuthoritySets(c.source.state.accounts, c.source.marshaller, c.source.hasher,
		c.source.maxBytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers, token)
	if err != nil {
		return nil, nil, err
	}
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	if err != nil {
		return nil, nil, err
	}
	sets := make([]*authorityBody, len(raw))
	for i, body := range raw {
		if sets[i], err = bodies.decode(body); err != nil || !bytes.Equal(sets[i].hash, hashes[i]) {
			return nil, nil, errActivationRecord
		}
	}
	return sets, bundle, nil
}

func activationSet(body *authorityBody) scopedAuthoritySet {
	set := scopedAuthoritySet{id: body.id, hash: body.hash, predecessor: body.predecessorHash,
		version: binary.BigEndian.Uint64(body.version), threshold: body.threshold, members: body.members}
	if len(body.predecessorVersion) != 0 {
		set.predecessorVersion = binary.BigEndian.Uint64(body.predecessorVersion)
	}
	return set
}

// VerifyActivation is activationHost.
func (h *activationCallHost) VerifyActivation(domain, token, intentID, intentBody, genesis, certificates []byte,
	at HeaderMilliseconds, epoch uint32) (activationGenesis, error) {
	var none activationGenesis
	if h == nil || len(genesis) == 0 || len(certificates) == 0 {
		return none, errActivationRecord
	}
	c := h.approvals
	context, err := h.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return none, err
	}
	time, timeEpoch, err := scopedAdmissionTime(context)
	if err != nil {
		return none, err
	}
	if time != at || timeEpoch != epoch {
		return none, ErrInactiveHeaderTime
	}
	intent, err := c.codec.decodeBody(intentBody)
	if err != nil {
		return none, err
	}
	_, _, id, err := c.codec.identity(intent)
	if err != nil || !bytes.Equal(id, intentID) || !bytes.Equal(intent.networkDomain, domain) {
		return none, errActivationRecord
	}

	// The genesis CEB against the intent.
	b, err := decodeCEB(c.codec, genesis)
	if err != nil {
		return none, err
	}
	family, err := core.ConvertESDTTypeToUint32(string(intent.requestedTokenFamily))
	if err != nil || b.epoch != 1 || !bytes.Equal(b.token, token) || b.tokenType != family ||
		!bytes.Equal(b.programID, intent.programID) {
		return none, errActivationRecord
	}
	// The CEB's immutable single supply-origin locus must be that account's
	// actual native shard. Address classification is necessary but is not a
	// proof of code absence, possession or lawful role assignment.
	if b.supplyOriginShard >= h.coordinator.NumberOfShards() ||
		h.coordinator.ComputeId(b.supplyOrigin) != b.supplyOriginShard ||
		core.IsSmartContractAddress(b.supplyOrigin) || core.IsSystemAccountAddress(b.supplyOrigin) {
		return none, errActivationRecord
	}
	if cebHighImpact(b) && !h.synthetic {
		// A high-impact capability is not admitted outside a configuration
		// explicitly classified synthetic.
		return none, errActivationRecord
	}
	// "Activation uses only these canonical-final installed sets" (Part A
	// L2347-2351): the genesis CEB must pin exactly the sets installed for
	// the token, each under its role as purpose — its authority bundle hash
	// is the installed bundle.
	installed, bundle, err := h.installedSets(token)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(b.authorityBundleHash, bundle) {
		return none, errActivationRecord
	}

	// The token's own state.
	stored, err := c.source.intent(intentID)
	if err != nil {
		return none, err
	}
	account, err := c.source.state.systemAccount()
	if err != nil {
		return none, err
	}
	activation, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return none, err
	}
	bootstrap, err := c.source.frame(token, intentID, []byte("BootstrapDeny"))
	if err != nil || stored == nil || stored.status != "CONSUMED" || !bytes.Equal(stored.tokenID, token) ||
		!bytes.Equal(stored.encoded, intentBody) || !bytes.Equal(activation, bootstrap) {
		return none, errActivationRecord
	}
	plane, err := h.activationPlane()
	if err != nil {
		return none, err
	}

	// The sets, from this node's state and from the stored intent.
	decision, err := c.fields(intent.issuerProgramAdmissionDecision, 6, c.bounds.bytes)
	if err != nil {
		return none, err
	}
	named, err := c.fields(decision[0], 3, c.bounds.bytes)
	if err != nil {
		return none, err
	}
	d, scope, err := c.decodeBootstrapAdmissionDecision(h.admissions, intent, named[1])
	if err != nil {
		return none, err
	}
	// The native installation's complete ordered list must still be the
	// exact original intent's programme-scoped bodies, not only a bundle
	// commitment matching the proposed CEB. The stored list follows the
	// intent's order; the CEB's independent canonical ordering is unchanged.
	if len(installed) != len(intent.proposedProgramAuthoritySetBodies) ||
		len(installed) != len(intent.proposedProgramAuthoritySetHashes) {
		return none, errActivationRecord
	}
	for i, set := range installed {
		if !bytes.Equal(set.raw, intent.proposedProgramAuthoritySetBodies[i]) ||
			!bytes.Equal(set.hash, intent.proposedProgramAuthoritySetHashes[i]) ||
			!bytes.Equal(set.owner, d.owner) || !bytes.Equal(set.programme, d.program) {
			return none, errActivationRecord
		}
	}
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	if err != nil {
		return none, err
	}
	admissionBody, _, err := h.admissions.readAuthorityPurposeHead(context, d.owner, d.program, registrationAdmissionPurpose, h.roles.admission, bodies)
	if err != nil {
		return none, err
	}
	independentPurpose, err := h.admissions.readBootstrapIndependentPurpose(context, d.owner, d.program, h.roles.independent, bodies)
	if err != nil {
		return none, err
	}
	// The Program Administration set is the installed one, never the intent's
	// body as such.
	var possessionBody *authorityBody
	for _, set := range installed {
		if !bytes.Equal(set.role, []byte(registrationPARole)) {
			continue
		}
		if possessionBody != nil || !bytes.Equal(set.owner, d.owner) || !bytes.Equal(set.programme, d.program) {
			return none, errActivationRecord
		}
		possessionBody = set
	}
	if possessionBody == nil {
		return none, errActivationRecord
	}
	admission, independent, possession := activationSet(admissionBody), activationSet(independentPurpose.body), activationSet(possessionBody)

	// The certificates. Every set signs the same payload: the set of Part A
	// L2391-2392, which binds the exact genesis CEB by its hash.
	payload, err := c.codec.frame(domain, token, intentID, d.commitment, c.codec.hasher.Compute(string(genesis)))
	if err != nil {
		return none, err
	}
	// The scoped check names an activation by its use; its request carries no
	// purpose text. The action and its owner are the intent: the association
	// of the token is the only source of that identifier (Part A L2389).
	request := scopedAuthorityRequest{use: scopedActivation, phase: scopedDirect,
		locus: core.MetachainShardId, targetShard: core.MetachainShardId, domain: domain, scope: scope, subject: token,
		action: intentID, owner: intentID, digest: c.codec.hasher.Compute(string(payload))}
	classRole := independentPurpose.classRole
	binding, err := newScopedBootstrapIndependentBinding(request, classRole, independent)
	if err != nil {
		return none, err
	}
	view := scopedAuthorityView{request: request.clone(), time: context,
		current:              map[string]scopedAuthoritySet{scopedIPAA: admission, string(classRole): independent},
		bootstrapIndependent: binding,
		proposed:             map[string]scopedAuthoritySet{scopedPA: possession},
		plane:                plane, activation: "BootstrapDeny", intent: "CONSUMED", highImpact: cebHighImpact(b),
		scopeAppointment: &scopedAppointmentContext{owner: d.owner, scope: scope, domain: domain},
		issuerIdentity:   intent.issuer, memberRule: scopedSyntheticThresholdOnly}
	slots := len(activationSlots) - 1
	if view.highImpact {
		// No set of the further role is in this node's state at activation, so
		// the check below refuses: a high-impact genesis CEB has no positive
		// path yet.
		slots = len(activationSlots)
	}
	requirements, _, err := scopedAuthorityPlan(request, view)
	if err != nil || len(requirements) != slots {
		return none, errActivationRecord
	}
	raw, err := registrationBoundedFields(c.codec, certificates, slots, slots, c.codec.maxBytes)
	if err != nil {
		return none, errActivationRecord
	}
	proofs := make([]scopedAuthorityProof, slots)
	for i := range proofs {
		if proofs[i], err = decodeScopedAuthorityProof(c.codec, h.limits, raw[i], requirements[i]); err != nil {
			return none, err
		}
	}
	if err = verifyScopedAuthorityAt(context, c.codec, &protectedViewReader{view}, request, proofs, h.limits); err != nil {
		return none, err
	}

	// The counters activation initializes: the token-subject classes of the
	// committed list. Root and network subjects are initialized in genesis
	// and root state (Part A L1499-1501). A programme-subject class has no
	// approved subject identity (SP2-28, B11 point P-4) and refuses.
	out := activationGenesis{token: bytes.Clone(token), closurePlan: bytes.Clone(b.closurePlan), epoch: b.epoch, body: b}
	for _, class := range h.classes {
		switch governedSubjectKind(class.SubjectKind) {
		case governedSubjectToken:
			subject, e := c.codec.frame([]byte{class.SubjectKind}, token)
			if e != nil {
				return none, e
			}
			out.classes = append(out.classes, activationActionClass{subject, []byte(class.Name)})
		case governedSubjectProgramme:
			return none, errActivationRecord
		}
	}
	if len(out.classes) == 0 {
		return none, errActivationRecord
	}
	return out, nil
}

package drwa

import "bytes"

// The class's independently authenticated driver policy establishes whether
// this role is genuinely essential now. A role name or prior proposal floor
// alone cannot establish this circumstance. No default is installed.
type programmeRecoveryPhaseAuthorityReader interface {
	VerifyRecoveryEssentialRole(protectedRecoveryDependencyRequest, recoveryHead) error
}

// ReadProtectedRecoveryDependency supplies the D03 read-only current-phase
// contract from the existing P11 parent. It does not admit/authorize a child,
// reserve its target, or replace the serialized recovery head.
func (p *programmeRecoveryRecords) ReadProtectedRecoveryDependency(req protectedRecoveryDependencyRequest) (protectedRecoveryDependencyFact, error) {
	var fact protectedRecoveryDependencyFact
	r := p.requal
	// Owner decision 246: P11-in-P11 is not a supported positive
	// dependency, even if a future encoding could fit the byte limit.
	if r.gas == nil || req.target == scopedPA || req.target == scopedPR {
		return fact, errProgrammeRecovery
	}
	g := r.gas
	err := verifyRegistrationState(r.current.boundary.stores, func() error {
		size := g.codec.hasher.Size()
		if len(req.parent) != size || len(req.child) != size || len(req.parentDigest) != size ||
			len(req.childDigest) != size || bytes.Equal(req.parent, req.child) || req.target == "" {
			return errProgrammeRecovery
		}
		a, _, _, err := g.load(req.parent)
		if err != nil || !a.protected || a.status != "IN_PROGRESS" || a.expiry != 0 ||
			!p.matchesClass(a.proposal.class, a.proposal.payload) ||
			!bytes.Equal(a.digest, req.parentDigest) || !bytes.Equal(a.proposal.token, req.token) {
			return keepNodeLocalFault(err, errProgrammeRecovery)
		}
		if _, _, _, err = g.active(a); err != nil {
			return err
		}
		h, _, err := p.read(req.token)
		if err != nil || h.inactive() || !bytes.Equal(h.action, a.id) || !bytes.Equal(h.digest, a.digest) ||
			!bytes.Equal(h.payload, a.proposal.payload) {
			return keepNodeLocalFault(err, errProgrammeRecovery)
		}
		body, err := decodeProgrammeRecoveryPayload(g.codec, h.payload)
		if err != nil || len(body.parent) != 0 {
			return errProgrammeRecovery
		}
		roles := make([]string, len(body.roles))
		for i, role := range body.roles {
			roles[i] = string(role)
		}
		floor, err := recoveryRoles(roles)
		if err != nil || !floor[req.target] {
			return errProgrammeRecovery
		}
		plan, err := decodeRequalificationPlan(g.codec, body.plan)
		if err != nil {
			return err
		}
		plan.targetEpoch = h.targetEpoch
		if err = r.verifyReservation(a, plan); err != nil {
			return err
		}
		epoch, hash := h.current()
		if _, err = r.current.current.resolve(req.token, epoch, hash); err != nil {
			return err
		}
		reader, ok := p.host.(programmeRecoveryPhaseAuthorityReader)
		if !ok {
			return errProgrammeRecovery
		}
		// The authority producer receives only detached decoded state. IDs
		// and the returned fact remain bound to the authenticated request.
		snapshot := protectedRecoveryDependencyRequest{
			parent: bytes.Clone(req.parent), parentDigest: bytes.Clone(req.parentDigest),
			child: bytes.Clone(req.child), childDigest: bytes.Clone(req.childDigest),
			token: bytes.Clone(req.token), target: req.target,
		}
		if err = reader.VerifyRecoveryEssentialRole(snapshot, h); err != nil {
			return err
		}
		fact = protectedRecoveryDependencyFact{
			parent: bytes.Clone(req.parent), child: bytes.Clone(req.child),
			essentialRole: req.target, cannotExpire: true, cannotCancel: true,
		}
		return nil
	})
	if err != nil {
		return protectedRecoveryDependencyFact{}, err
	}
	return fact, nil
}

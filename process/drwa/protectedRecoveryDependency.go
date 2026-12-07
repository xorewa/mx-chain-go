package drwa

import (
	"bytes"
)

// Entry 243 caps the synthetic nested profile separately in record and
// aggregate bytes. The entire immutable linked body counts, including its
// parent identifier; the earlier unlinked measurement is not a waiver.
const (
	protectedDependencyRecords   = uint64(702)
	protectedDependencyAggregate = uint64(213)
)

// The existing class owner supplies the exact current phase fact. It is
// scoped to both immutable action identities, and must be evaluated from
// canonical state in the same boundary. No default or requester premise exists.
// The class owner remains responsible for actual recovery effects (SP2-55).
type protectedRecoveryDependencyReader interface {
	ReadProtectedRecoveryDependency(protectedRecoveryDependencyRequest) (protectedRecoveryDependencyFact, error)
}

type protectedRecoveryDependencyRequest struct {
	parent, parentDigest, child, childDigest, token []byte
	target                                          string
}

type protectedRecoveryDependencyFact struct {
	parent, child []byte
	essentialRole string
	cannotExpire  bool
	cannotCancel  bool
}

// checkRecoveryDependency admits only one child of one non-removable live
// root, with one essential target and an independently eligible authority
// row. It is read-only, before admission and again before authorization/start.
// A child is bound by the full parent identifier in its immutable payload.
func (h *protectedAdmissionHost) checkRecoveryDependency(body protectedRecoveryBody, id, digest, envelope []byte, existing bool, retained uint64) error {
	g := h.records
	if bytes.Equal(body.parent, id) || g.protected != 2 ||
		g.aggregateFootprint.totalBytes > protectedDependencyAggregate {
		return errGovernedActionRecord
	}
	occupancy, err := g.liveTokenActions(body.token)
	if err != nil {
		return err
	}
	expected := uint64(1)
	if existing {
		expected++
	}
	if occupancy.protected != expected {
		return errGovernedActionRecord
	}
	var parentMember, childMember bool
	for _, member := range occupancy.members {
		if member.protected {
			parentMember = parentMember || bytes.Equal(member.id, body.parent)
			childMember = childMember || bytes.Equal(member.id, id)
		}
	}
	if !parentMember || childMember != existing {
		return errGovernedActionRecord
	}
	parent, key, raw, err := g.load(body.parent)
	if err != nil {
		return err
	}
	if !parent.protected || parent.status != "IN_PROGRESS" || parent.expiry != 0 ||
		!bytes.Equal(parent.proposal.subject, body.subject) || !bytes.Equal(parent.proposal.token, body.token) {
		return errGovernedActionRecord
	}
	// Owner decision 246: a second PA/PR loss inside a live P11
	// recovery remains refused. This is a class boundary, not merely a
	// consequence of the measured current byte limit. No write occurs.
	if g.recovery != nil && g.recovery.isClass(parent.proposal.class) && g.recovery.isClass(body.class) {
		return errProgrammeRecovery
	}
	if len(body.targets) != 1 {
		return errGovernedActionRecord
	}
	root, recovery, err := h.recovery(parent.envelope)
	if err != nil || !recovery || len(root.parent) != 0 || !root.roles[body.targets[0]] {
		return errGovernedActionRecord
	}
	parentBytes := uint64(len(key) + len(raw))
	childKey, err := g.key("action", g.domain, id)
	if err != nil {
		return err
	}
	childRaw, err := g.codec.frame(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil)
	if err != nil {
		return err
	}
	childBytes := uint64(len(childKey) + len(childRaw))
	if !protectedReservationFits(parentBytes, childBytes, protectedDependencyRecords) {
		return errGovernedActionRecord
	}
	if !existing {
		growth, growthErr := protectedLiveRecordGrowth(g.codec, envelope, digest, "PROPOSED")
		if growthErr != nil || !protectedReservationFits(retained, growth, h.retainedBytes) ||
			!protectedReservationFits(retained+growth, parentBytes, h.retainedBytes) {
			return errGovernedActionRecord
		}
	}
	reader, ok := h.recoveryDependencyReader(parent.proposal.class)
	if !ok {
		return errGovernedActionRecord
	}
	return verifyRegistrationState(g.boundary.stores, func() error {
		fact, err := reader.ReadProtectedRecoveryDependency(protectedRecoveryDependencyRequest{
			parent: bytes.Clone(parent.id), parentDigest: bytes.Clone(parent.digest),
			child: bytes.Clone(id), childDigest: bytes.Clone(digest), token: bytes.Clone(body.token), target: body.targets[0],
		})
		if err != nil {
			return err
		}
		if !bytes.Equal(fact.parent, parent.id) || !bytes.Equal(fact.child, id) ||
			fact.essentialRole != body.targets[0] || !fact.cannotExpire || !fact.cannotCancel {
			return errGovernedActionRecord
		}
		return nil
	})
}

// An independent dependent certificate must also be independent of the
// unavailable authority sets of the root. Do not infer independence merely
// from different role names. The existing verifier checks the certificate
// and its current row; this additional check only narrows eligibility.
func (h *protectedAdmissionHost) dependencyAuthorityIndependent(body protectedRecoveryBody, view scopedAuthorityView, row scopedRecoveryRow) error {
	parent, _, _, err := h.records.load(body.parent)
	if err != nil {
		return err
	}
	root, recovery, err := h.recovery(parent.envelope)
	if err != nil || !recovery {
		return errGovernedActionRecord
	}
	// Check the whole selected child row at every phase, not just the
	// signer of the current certificate.
	signing := append([]string{row.proposer, row.admission}, row.execution...)
	for _, target := range root.targets {
		unavailable, ok := view.current[target]
		if !ok || len(unavailable.members) == 0 || uint64(len(unavailable.members)) > h.limits.members {
			return errGovernedActionRecord
		}
		for _, role := range signing {
			signer, ok := view.current[role]
			if role == target || !ok || len(signer.members) == 0 || uint64(len(signer.members)) > h.limits.members ||
				validateProgrammeAuthorityIndependentPair(unavailable.id, signer.id, unavailable.members, signer.members) != nil {
				return errGovernedActionRecord
			}
		}
	}
	return nil
}

// The recovery class that owns the parent supplies the canonical phase
// predicate; a generic host cannot stand in for an installed P11 owner.
func (h *protectedAdmissionHost) recoveryDependencyReader(class []byte) (protectedRecoveryDependencyReader, bool) {
	if p := h.records.recovery; p != nil && p.isClass(class) {
		return p, true
	}
	reader, ok := h.inner.(protectedRecoveryDependencyReader)
	return reader, ok
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// R04-G1: read the retained root-class counter; never initialize or advance it.
// Class IDs, domain, time limits, native initialization and execution are HOLD.
type r04GASFields struct {
	subject, counterKey, envelope, digest, id []byte
	nonce                                     uint64
}

func mapR04GAS(g *governedActionRecords, root r04Reference, class, payload, bindings []byte, proposed, earliest, until HeaderMilliseconds) (r04GASFields, error) {
	if g == nil || g.codec == nil || g.codec.state == nil || !root.valid() || len(g.domain) == 0 ||
		earliest < proposed || until <= earliest {
		return r04GASFields{}, ErrRootEffectivity
	}
	c, ok := g.subjects[string(class)]
	if !ok || c.kind != governedSubjectRoot || c.tokenAffecting {
		return r04GASFields{}, ErrRootEffectivity
	}
	subject, err := g.governedSubject(governedSubjectRoot, root.setID)
	if err != nil {
		return r04GASFields{}, err
	}
	key, err := g.key("nonce", g.domain, subject, class)
	if err != nil {
		return r04GASFields{}, err
	}
	raw, err := g.read(key)
	if err != nil || len(raw) != 8 {
		return r04GASFields{}, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	nonce := binary.BigEndian.Uint64(raw)
	if nonce == math.MaxUint64 {
		return r04GASFields{}, ErrRootEffectivity
	}
	p := governedActionProposal{subject: subject, class: class, payload: payload, bindings: bindings, nonce: nonce, earliest: earliest, until: until}
	envelope, err := g.envelope(p, proposed)
	if err != nil {
		return r04GASFields{}, err
	}
	digest, id := g.identity(envelope, p)
	return r04GASFields{subject, key, envelope, digest, id, nonce}, nil
}

// R04-ENROL/COLD: these are observations from the eventual independent
// enrollment/custody and proof verifier, NOT requester arguments, key proofs
// or an enrollment mechanism. A designation alone never satisfies cold.
type r04EnrolledMember struct {
	identity, controller []byte
	coldEligible         bool
}
type r04RosterObservation struct {
	ref             r04Reference
	enrolled        []r04EnrolledMember
	verifiedSigners [][]byte
}

func (m *r04FieldMapping) checkThreshold(v r04VersionDraft, o r04RosterObservation) error {
	fields, err := m.version(v)
	if err != nil || !fields.ref.equal(o.ref) || len(o.enrolled) != len(v.members) ||
		uint64(len(o.verifiedSigners)) < v.threshold || len(o.verifiedSigners) > len(v.members) {
		return ErrRootEffectivity
	}
	controls := make(map[string]bool, len(o.enrolled))
	eligible := make(map[string]bool, len(o.enrolled))
	for i, e := range o.enrolled {
		if !bytes.Equal(e.identity, v.members[i].identity) || len(e.controller) == 0 ||
			controls[string(e.controller)] || v.lineage == RootRecoveryAuthority && !e.coldEligible {
			return ErrRootEffectivity
		}
		controls[string(e.controller)] = true
		eligible[string(e.identity)] = true
	}
	for _, signer := range o.verifiedSigners {
		if !eligible[string(signer)] {
			return ErrRootEffectivity
		}
		delete(eligible, string(signer))
	}
	return nil
}

// M39 proof method: exact binding of independent authenticated observations
// from the native fixed release, review, adoption quorum/criterion, activation
// header/finality and custody owners. No implementation of that reader, actual
// constitutional mandate, validator set, keys, activation epoch or proof
// encoding is selected by 250. This verifier is not an authorization result.
type r04M39Subject struct {
	domain, transition, release, adoption, activation []byte
	validatorSet, adoptionCriterion                   []byte
	activationEpoch                                   uint32
	old, target                                       r04Reference
}
type r04M39Observation struct {
	subject                             r04M39Subject
	healthyCurrent                      bool
	releaseReviewer, adopter            r04EnrolledMember
	currentConsent, successorPossession r04RosterObservation
}
type r04M39ProofReader interface {
	ReadVerifiedR04M39(r04M39Subject) (r04M39Observation, error)
	// Independent native proofs for each exact binding. A read of the
	// reviewed release cannot stand in for validator adoption or activation.
	VerifyR04Release(r04M39Subject) error
	VerifyR04Adoption(r04M39Subject) error
	VerifyR04Activation(r04M39Subject) error
	IsInterfaceNil() bool
}

func (s r04M39Subject) equal(o r04M39Subject) bool {
	return bytes.Equal(s.domain, o.domain) && bytes.Equal(s.transition, o.transition) &&
		bytes.Equal(s.release, o.release) && bytes.Equal(s.adoption, o.adoption) &&
		bytes.Equal(s.activation, o.activation) && bytes.Equal(s.validatorSet, o.validatorSet) && bytes.Equal(s.adoptionCriterion, o.adoptionCriterion) && s.activationEpoch == o.activationEpoch && s.old.equal(o.old) && s.target.equal(o.target)
}

func (m *r04FieldMapping) verifyM39Method(reader r04M39ProofReader, s r04M39Subject, current, successor r04VersionDraft) error {
	if check.IfNil(reader) || s.old.lineage != RootNetworkGovernance || !s.target.successorOf(s.old) ||
		!r04Digests(s.domain, s.transition, s.release, s.adoption, s.activation, s.validatorSet, s.adoptionCriterion) ||
		successor.predecessor == nil || !successor.predecessor.equal(s.old) {
		return ErrRootEffectivity
	}
	if reader.VerifyR04Release(s) != nil || reader.VerifyR04Adoption(s) != nil || reader.VerifyR04Activation(s) != nil {
		return ErrRootEffectivity
	}
	o, err := reader.ReadVerifiedR04M39(s)
	if err != nil || !s.equal(o.subject) || !o.healthyCurrent ||
		!s.old.equal(o.currentConsent.ref) || !s.target.equal(o.successorPossession.ref) ||
		m.checkSuccessionRosters(current, successor, o.currentConsent, o.successorPossession) != nil {
		return ErrRootEffectivity
	}
	// Separate roles and distinct independent current/successor membership.
	return r04DisjointControls([]r04EnrolledMember{o.releaseReviewer, o.adopter}, o.currentConsent.enrolled, o.successorPossession.enrolled)
}

func (m *r04FieldMapping) checkSuccessionRosters(current, successor r04VersionDraft, old, target r04RosterObservation) error {
	if !target.ref.successorOf(old.ref) || successor.predecessor == nil || !successor.predecessor.equal(old.ref) ||
		m.checkThreshold(current, old) != nil || m.checkThreshold(successor, target) != nil {
		return ErrRootEffectivity
	}
	return r04DisjointControls(old.enrolled, target.enrolled)
}

func r04DisjointControls(groups ...[]r04EnrolledMember) error {
	identities, controllers := map[string]bool{}, map[string]bool{}
	for _, group := range groups {
		for _, e := range group {
			if len(e.identity) == 0 || len(e.controller) == 0 || identities[string(e.identity)] || controllers[string(e.controller)] {
				return ErrRootEffectivity
			}
			identities[string(e.identity)], controllers[string(e.controller)] = true, true
		}
	}
	return nil
}

// R04-BOUNDS: caller must supply a measured explicit profile. Zero means
// absent, never unlimited. Count both key and value bytes and all retained
// obligations before any allocation/write by the eventual native owner.
// The detached baseline is not an installed price or native operation cap.
type r04RecordWork struct{ key, value []byte }
type r04WorkBounds struct{ recordBytes, keyBytes, records, retainedBytes, proofBytes, proofCount uint64 }
type r04Work struct{ retainedBytes, proofBytes uint64 }

func r04Preflight(b r04WorkBounds, retained uint64, records []r04RecordWork, proofs [][]byte) (r04Work, error) {
	if b.recordBytes == 0 || b.keyBytes == 0 || b.records == 0 || b.retainedBytes == 0 || b.proofBytes == 0 || b.proofCount == 0 ||
		len(records) == 0 || uint64(len(records)) > b.records || uint64(len(proofs)) > b.proofCount || retained > b.retainedBytes {
		return r04Work{}, ErrRootEffectivity
	}
	for _, r := range records {
		k, v := uint64(len(r.key)), uint64(len(r.value))
		if k == 0 || v == 0 || k > b.keyBytes || v > b.recordBytes || k > b.retainedBytes-retained {
			return r04Work{}, ErrRootEffectivity
		}
		retained += k
		if v > b.retainedBytes-retained {
			return r04Work{}, ErrRootEffectivity
		}
		retained += v
	}
	var proofBytes uint64
	for _, proof := range proofs {
		size := uint64(len(proof))
		if size == 0 || size > b.proofBytes-proofBytes {
			return r04Work{}, ErrRootEffectivity
		}
		proofBytes += size
	}
	return r04Work{retained, proofBytes}, nil
}

// Entry 250 holds all five actual phase/payer allocations, M38, actual
// appointments, domain/IDs, timing, proof inputs, retention limits and prices.
// No positive ceremony admission exists on this synthetic methods line.
var errR04AdmissionHeld = errors.New("R04 actual ceremony admission held by owner decision 250")

func r04ActualAdmission(RootLineage, RootSuccessionMode) error {
	return errR04AdmissionHeld
}

// P1-07: original release provenance and subsequent domain-bound possession
// are separate native reads in one evaluated state. An explicit initialized
// pointer does not establish either. No actual native reader is installed.
type r04InitialProofReader interface {
	ReadOriginalGenesisProvenance(r04Reference, []byte) error
	ReadPostGenesisPossession(r04Reference, []byte, []byte) error
	IsInterfaceNil() bool
}

func verifyR04InitialMethod(reader r04InitialProofReader, r r04Reference, release, domain []byte) error {
	if check.IfNil(reader) || !r.valid() || r.version.Version != 1 || !r04Digests(release, domain) {
		return ErrRootEffectivity
	}
	if err := reader.ReadOriginalGenesisProvenance(r, release); err != nil {
		return err
	}
	return reader.ReadPostGenesisPossession(r, release, domain)
}

// R04-G2: native header window method; no default time values.
func r04ScheduleMethod(context *HeaderTimeContext, minimum, maximum, earliest, until HeaderMilliseconds) (*governedActionWindow, error) {
	if minimum == 0 || maximum == 0 {
		return nil, ErrRootEffectivity
	}
	return newGovernedActionWindow(context, minimum, maximum, earliest, until)
}

// Retained cardinalities are independently measured. No removal of existing
// obligations to create capacity. No numeric operational bounds are selected.
type r04RetentionCounts struct{ versions, transitions, credits uint64 }

func r04RetentionPreflight(maximum, retained, additional r04RetentionCounts) error {
	fit := func(limit, existing, added uint64) bool {
		return limit != 0 && existing <= limit && added <= limit-existing
	}
	if !fit(maximum.versions, retained.versions, additional.versions) ||
		!fit(maximum.transitions, retained.transitions, additional.transitions) ||
		!fit(maximum.credits, retained.credits, additional.credits) {
		return ErrRootEffectivity
	}
	return nil
}

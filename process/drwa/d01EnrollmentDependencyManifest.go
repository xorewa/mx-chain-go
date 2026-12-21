package drwa

import (
	"bytes"
	"crypto/sha256"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// The assessment owner is the existing independent S02 reader, not a new
// appointment or source. This optional read point requires the actual
// statement-bound, locally resolvable references covering all five assessed
// facts and the admitted attestor. No reference is invented from an unversioned
// commitment or from a proof's signature.
type d01EnrollmentAssessmentReferencesSource interface {
	d01AssessmentMaterialSource
	ReadAuthenticatedD01EnrollmentReferences(*HeaderTimeContext, []byte, []byte) ([]LocalDependencyReference, error)
}

// D01EnrollmentInterpretationReferences is a typed local interpretation read,
// not an allocation of these references' kind, ID or version. The original
// native source must resolve the exact applicable versioned profile, schema
// and gas material under the authenticated active release/profile.
type D01EnrollmentInterpretationReferences struct {
	Profile, Schema, Gas LocalDependencyReference
}

type nativeD01EnrollmentInterpretationSource interface {
	FinalityEvidenceSource
	ReadAuthenticatedD01EnrollmentInterpretationAt(*HeaderTimeContext, [32]byte, []byte) (D01EnrollmentInterpretationReferences, error)
}

// Held O52 input; the authorities themselves are derived from the authenticated
// inline enrollment material, not selected by this manifest.
type d01EnrollmentDependencyManifest struct {
	scope, key, original, target, requiredSet []byte
	assessment                                []LocalDependencyReference
	interpretation                            D01EnrollmentInterpretationReferences
}

func (c *d01EnrollmentReplicaCoordinates) withManifest(codec *registrationRecords, manifest *d01EnrollmentDependencyManifest) ([]byte, error) {
	if c == nil || codec == nil || check.IfNil(codec.hasher) || manifest == nil || len(manifest.assessment) == 0 ||
		len(c.scope) == 0 || len(c.scope) > codec.maxBytes || !d01LogicalRecordKey(c.key, codec.hasher.Size()) ||
		len(c.original) != codec.hasher.Size() || len(c.target) != codec.hasher.Size() ||
		len(c.requiredSet) != codec.hasher.Size() ||
		codec.maxBytes/2 < 5 || len(manifest.assessment) > codec.maxBytes/2-5 ||
		!bytes.Equal(c.scope, manifest.scope) || !bytes.Equal(c.key, manifest.key) ||
		!bytes.Equal(c.original, manifest.original) || !bytes.Equal(c.target, manifest.target) ||
		!bytes.Equal(c.requiredSet, manifest.requiredSet) {
		return nil, errCurrentLocalDependency
	}
	refs := append([]LocalDependencyReference{}, c.authorities[:]...)
	refs = append(refs, manifest.assessment...)
	refs = append(refs, manifest.interpretation.Profile, manifest.interpretation.Schema, manifest.interpretation.Gas)
	frames := make([][]byte, 1, len(refs)+1)
	frames[0] = []byte(LocalDependencyCommitmentTag)
	remaining := codec.maxBytes
	for _, ref := range refs {
		frame, err := codec.frameBatch(true, ref.Kind, ref.ID, ref.Version, ref.Hash)
		if err != nil || len(frame) > remaining {
			return nil, keepNodeLocalFault(err, errCurrentLocalDependency)
		}
		remaining -= len(frame)
		frames = append(frames, frame)
	}
	if _, err := codec.frameBatch(true, frames...); err != nil {
		return nil, keepNodeLocalFault(err, errCurrentLocalDependency)
	}
	return LocalDependencyCommitment(codec.hasher, refs)
}

// resolveD01InterpretationMaterial resolves the actual selected reference
// under the existing protected dependency key convention. The canonical
// reference must come from the authenticated interpretation owner; no token
// CEB or static public descriptor is a substitute. Part A 5419–5454; O52.
func (p *d01EnrollmentProducer) resolveD01InterpretationMaterial(ref LocalDependencyReference) ([]byte, error) {
	key, err := p.gate.current.referenceKey(currentLocalReference{ref.Kind, ref.ID, ref.Version, ref.Hash})
	if err != nil {
		return nil, err
	}
	value, err := p.gate.current.read(key)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p.gate.codec.hasher.Compute(string(value)), ref.Hash) {
		return nil, errCurrentLocalDependency
	}
	return value, nil
}

// The profile reference must resolve the exact already authenticated content;
// its native reference hash and the existing startup SHA-256 are distinct
// content checks, not interchangeable pin declarations.
func (p *d01EnrollmentProducer) verifyD01InterpretationMaterial(refs D01EnrollmentInterpretationReferences, active [32]byte) error {
	if active == ([32]byte{}) {
		return errCurrentLocalDependency
	}
	profile, err := p.resolveD01InterpretationMaterial(refs.Profile)
	if err != nil {
		return err
	}
	if sha256.Sum256(profile) != active {
		return errCurrentLocalDependency
	}
	if _, err = p.resolveD01InterpretationMaterial(refs.Schema); err != nil {
		return err
	}
	_, err = p.resolveD01InterpretationMaterial(refs.Gas)
	return err
}

// resolveD01EnrollmentManifest joins the exact evaluated native owner, the
// existing INITIAL-only active profile source and the independent assessment
// source. Neither source can be chosen by a replica or ACK message. Where
// the required admitted reference interpretation is unavailable, refuse;
// an otherwise complete enrollment is not authority to infer it.
func (p *d01EnrollmentProducer) resolveD01EnrollmentManifest(operation *rollbackOperation, context *HeaderTimeContext, f *FinalityImport,
	coordinates *d01EnrollmentReplicaCoordinates) (*d01EnrollmentApplicationPhase, error) {
	if p == nil || p.gate == nil || p.gate.codec == nil || p.gate.codec.state == nil || p.gate.current == nil || p.boundary == nil ||
		check.IfNil(p.time) || f == nil || coordinates == nil ||
		f.args.Accounts != p.gate.codec.state.accounts || !f.initialProfileConstructionAllowed() {
		return nil, errD01Enrollment
	}
	// All supplier reads borrow the original native journal. If a read
	// returns an error after a mutation, the original owner must roll it
	// back; no detached success observation may escape the journal.
	var phase *d01EnrollmentApplicationPhase
	err := operation.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		var readErr error
		phase, readErr = p.readD01EnrollmentManifest(context, f, coordinates)
		return readErr
	})
	if err != nil {
		return nil, err
	}
	return phase, nil
}

func (p *d01EnrollmentProducer) readD01EnrollmentManifest(context *HeaderTimeContext, f *FinalityImport,
	coordinates *d01EnrollmentReplicaCoordinates) (*d01EnrollmentApplicationPhase, error) {
	if _, err := p.context(context); err != nil {
		return nil, err
	}
	header, shard := context.HeaderIdentity()
	if shard != f.args.SelfShardID || shard != coordinates.consumer || !bytes.Equal(header, coordinates.consumerIdentity) {
		return nil, errD01Enrollment
	}
	assessmentOwner, ok := p.evidence.(*d01EnrollmentAssessmentOwner)
	if !ok || assessmentOwner == nil || assessmentOwner.reader == nil || assessmentOwner.reader.gate != p.gate {
		return nil, errD01Enrollment
	}
	assessment, ok := assessmentOwner.source.(d01EnrollmentAssessmentReferencesSource)
	if !ok || check.IfNil(assessment) {
		return nil, errD01Enrollment
	}
	interpretation, ok := f.args.Source.(nativeD01EnrollmentInterpretationSource)
	if !ok || check.IfNil(interpretation) {
		return nil, errCurrentLocalDependency
	}
	fields, err := p.d01FinalFields(coordinates.key, coordinates.envelope)
	if err != nil {
		return nil, err
	}
	body, _, err := p.decodeD01EnrollmentRecord(coordinates.scope, fields[3])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p.enrollmentKey(coordinates.scope), coordinates.key) ||
		!bytes.Equal(fields[4], coordinates.original) ||
		!bytes.Equal(p.gate.codec.hasher.Compute(string(coordinates.envelope)), coordinates.target) {
		return nil, errD01Enrollment
	}
	refsFromBody := [2]LocalDependencyReference{programmeAuthorityDependencyReference(body.cda), programmeAuthorityDependencyReference(body.fca)}
	for i, ref := range refsFromBody {
		actual := coordinates.authorities[i]
		if !bytes.Equal(ref.Kind, actual.Kind) || !bytes.Equal(ref.ID, actual.ID) ||
			!bytes.Equal(ref.Version, actual.Version) || !bytes.Equal(ref.Hash, actual.Hash) {
			return nil, errD01Enrollment
		}
	}
	var phase *d01EnrollmentApplicationPhase
	err = verifyReadOnlyNativeState(p.boundary.stores, func() error {
		if err = assessmentOwner.VerifyD01EnrollmentAssessment(context, bytes.Clone(body.statement), bytes.Clone(body.assessment)); err != nil {
			return err
		}
		refs, e := assessment.ReadAuthenticatedD01EnrollmentReferences(context, bytes.Clone(body.statement), bytes.Clone(body.assessment))
		if e != nil {
			return e
		}
		if len(refs) == 0 || len(refs) > p.gate.codec.maxBytes/2-5 {
			return errD01Enrollment
		}
		for _, ref := range refs {
			if _, e = p.resolveD01InterpretationMaterial(ref); e != nil {
				return e
			}
		}
		// Reuse the INITIAL owner's actual protected read, not a digest
		// claimed by the interpretation supplier.
		active := f.NativeInitialActiveProfileReader(f.args.Source)
		if active == nil {
			return errCurrentLocalDependency
		}
		digest, e := active(context)
		if e != nil {
			return e
		}
		if !f.args.MetaControlInitial.ProfileParams.MatchesProfileDigest(digest) {
			return errCurrentLocalDependency
		}
		profile, e := interpretation.ReadAuthenticatedD01EnrollmentInterpretationAt(context, digest, bytes.Clone(body.statement))
		if e != nil {
			return e
		}
		if e = p.verifyD01InterpretationMaterial(profile, digest); e != nil {
			return e
		}
		manifest := &d01EnrollmentDependencyManifest{scope: coordinates.scope, key: coordinates.key,
			original: coordinates.original, target: coordinates.target, requiredSet: coordinates.requiredSet,
			assessment: refs, interpretation: profile}
		phase, e = p.enrollmentApplicationPhase(coordinates, manifest)
		if e != nil {
			return e
		}
		// A changed active profile or evaluated context cannot authenticate
		// a commitment assembled in the former native context.
		after, e := active(context)
		if e != nil {
			return e
		}
		if after != digest {
			return errCurrentLocalDependency
		}
		_, e = p.context(context)
		return e
	}, errD01Enrollment)
	if err != nil {
		return nil, err
	}
	return phase, nil
}

// A local currentization requires the exact final-form enrollment in its
// authenticated execution parent, before it may consume that enrollment.
// This read-only preparation is not a replica write or an ACK. The selected
// G3 acknowledgement and bounded funded carrier are still separate gates.
func (p *d01EnrollmentProducer) verifyD01EnrollmentReplicaPrior(context *HeaderTimeContext, f *FinalityImport,
	coordinates *d01EnrollmentReplicaCoordinates, expectedEnrollmentHash []byte) error {
	if p == nil || p.gate == nil || p.gate.codec == nil || p.gate.codec.state == nil || f == nil || f.holderPrior == nil ||
		check.IfNil(p.time) || coordinates == nil || f.args.Accounts != p.gate.codec.state.accounts {
		return errD01Enrollment
	}
	if _, err := p.context(context); err != nil {
		return err
	}
	header, shard := context.HeaderIdentity()
	if shard == core.MetachainShardId || shard != f.args.SelfShardID || shard != coordinates.consumer ||
		!bytes.Equal(header, coordinates.consumerIdentity) {
		return errD01Enrollment
	}
	fields, err := p.d01FinalFields(coordinates.key, coordinates.envelope)
	if err != nil || !bytes.Equal(p.enrollmentKey(coordinates.scope), coordinates.key) ||
		!bytes.Equal(fields[4], coordinates.original) ||
		!bytes.Equal(p.gate.codec.hasher.Compute(string(coordinates.envelope)), coordinates.target) {
		return errD01Enrollment
	}
	_, enrollmentHash, err := p.decodeD01EnrollmentRecord(coordinates.scope, fields[3])
	if err != nil {
		return err
	}
	// The selected currentization request identifies the decoded enrollment
	// record. Its digest is not the target of the enclosing G3 phase.
	if !bytes.Equal(enrollmentHash, expectedEnrollmentHash) {
		return errD01Enrollment
	}
	physical, err := (&pendingFinalRecords{codec: p.gate.codec}).key("final", coordinates.key)
	if err != nil {
		return err
	}
	_, err = f.holderPrior.withPriorSystemTrieMode(context, true, func(tracker state.DataTrieTracker) error {
		raw, _, e := tracker.RetrieveValue(physical)
		if e != nil {
			return e
		}
		if !bytes.Equal(raw, coordinates.envelope) {
			return errD01Enrollment
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = p.context(context)
	return err
}

// The same authority-body reference convention is used before token
// reference and in bootstrap; the exact admitted body hash is already
// domain-framed by authorityBodyCodec.
func programmeAuthorityDependencyReference(body *authorityBody) LocalDependencyReference {
	return LocalDependencyReference{Kind: append([]byte(cebAuthorityKind), body.role...), ID: bytes.Clone(body.id),
		Version: bytes.Clone(body.version), Hash: bytes.Clone(body.hash)}
}

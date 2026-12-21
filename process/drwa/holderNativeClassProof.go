package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// holderCanonicalHead is the independent native history observation of the
// exact holder key at an authenticated execution parent. It is not a decoded
// current physical head and contains no caller-supplied proof or authority.
type holderCanonicalHead struct {
	version, commitment, origin                      []byte
	associationAuthority                             *NativeHolderOriginAuthority
	decisionEnvelope, certificateHash, requestDigest []byte
}

// NativeHolderCanonicalHead is detached historical data from the actual
// native retention owner, not a supplied proof, physical schema or authority.
// The class compares every field to its independently authenticated prior or
// original canonical promotion and retains its own copies.
type NativeHolderCanonicalHead struct {
	Version, Commitment, Origin []byte
}

// NativeHolderOriginAuthority names the exact independently retained admitted
// original decision authority and dependency commitments. It does not assert
// a competent current enrollment or substitute for native class evidence.
type NativeHolderOriginAuthority struct {
	Purpose, SetID, Hash    []byte
	Version                 uint64
	CEBHash, DependencyHash []byte
}

// NativeHolderHistorySource is the holder capability of the very same
// original native finality/retention owner. The classified factory only
// binds that original source, never an external receipt or a second registry.
// No current source may report success absent the approved independent
// accepted-genesis, retention, reachability and origin authority evidence.
type NativeHolderHistorySource interface {
	FinalityEvidenceRetentionSource
	holderAcceptedInventoryOwner
}

// The accepted native history owner must establish the complete approved
// genesis inventory, retained canonical origin and writer/restart continuity.
// F2's independent execution-parent root is supplied by the original reader,
// not a transaction. Missing history is neither first-use nor canonicality.
// These methods only read their own retained sources and cannot reenter the
// importer or open a second operation.
type holderAcceptedInventoryOwner interface {
	VerifyFirstHolderRecord(*HeaderTimeContext, []byte, []byte, []byte) error
	RetainedHolderRecord(*HeaderTimeContext, []byte, []byte, []byte) (NativeHolderCanonicalHead, error)
	// Resolve the original admitted certificate authority and CEB binding of
	// this exact canonical decision, independently of the current raw body.
	HolderDecisionOriginAuthority(*HeaderTimeContext, []byte, NativeHolderCanonicalHead) (NativeHolderOriginAuthority, error)
	VerifyHolderPromotion(key []byte, version uint64, predecessor, body, origin, canonicalEvidence []byte) error
	IsInterfaceNil() bool
}

// The actual native funding owner supplies the independently admitted tariff
// and whole-operation reserve under the original journal/charge owner. The
// exact workset count and encoded lengths are from the original importer.
// The vector/total account for finalization; the resource owner additionally
// verifies the full original native write reserve. No default, estimated
// price or second charge is introduced here.
type holderNativeResourceQuote struct {
	lengths                                    []int
	costs                                      []uint64
	registered                                 int
	total                                      uint64
	associationKeyBytes, associationValueBytes int
	// Revision 3 (R1 admission A-1): the immutable binding record's bytes,
	// in the same quote so the original execution gas and reserve cover it.
	bindingKeyBytes, bindingValueBytes int
	originalExecutionGas               uint64
}

type holderNativeResourceOwner interface {
	VerifyHolderWriteReserve(*HeaderTimeContext, HolderDecisionView, holderNativeResourceQuote) error
	HolderFinalizationGas(encodedLength, registeredItems int) uint64
	IsInterfaceNil() bool
}

// The same admitted funding owner must separately confirm the complete
// association/workset/retention reserve under its existing native tariff.
// The old envelope-only quote cannot establish this new cost.
type holderNativeSuccessResourceOwner interface {
	holderNativeResourceOwner
	VerifyHolderSuccessReserve(*HeaderTimeContext, HolderDecisionView, holderNativeResourceQuote) error
}

// The same actual resource owner must independently select original native
// execution gas (Owner181 #27a). The finalization vector/reserve is separate
// (#27b); neither can be used as a fallback for the other.
type holderNativeOriginalResourceOwner interface {
	holderNativeSuccessResourceOwner
	HolderOriginalExecutionGas(*HeaderTimeContext, HolderDecisionView, holderNativeResourceQuote) (uint64, error)
}

// The actual current CEB profile owner supplies the source eligibility
// interpretation only from its independently admitted current material.
type holderNativePolicyFacts interface {
	SourceMustRemainEligible(*HeaderTimeContext, []byte, uint64, []byte) (bool, error)
	IsInterfaceNil() bool
}

// holderNativeClassOwner is the class proof participant behind the sole
// existing HolderNativeWriter registry. There is no second importer or
// registry. The current parent and in-block canonical promotion are the real
// F2/F3 native sources; accepted retained history and actual resource/policy
// material are additional mandatory owners, never derived from raw absence.
type holderNativeClassOwner struct {
	writer    *HolderNativeWriter
	profile   bool
	inventory holderAcceptedInventoryOwner
	resources holderNativeResourceOwner
	policy    holderNativePolicyFacts
}

var _ holderFinalProfileOwner = (*holderNativeClassOwner)(nil)
var _ holderProfileProofOwner = (*holderNativeClassOwner)(nil)
var _ holderFirstProfileEvidenceOwner = (*holderNativeClassOwner)(nil)

// BindNativeRecordOwners is called before the sole classified native importer
// is published. Missing qualified upstream owners install closed actual
// classes, not a fixture or a fallback. Actual services must be supplied at
// construction of this same native owner.
func (w *HolderNativeWriter) BindNativeRecordOwners(inventory holderAcceptedInventoryOwner, resources holderNativeResourceOwner, policy holderNativePolicyFacts) error {
	if w == nil {
		return ErrHolderDecisionAdmission
	}
	profile := &holderNativeClassOwner{writer: w, profile: true, inventory: inventory, resources: resources, policy: policy}
	decision := &holderNativeClassOwner{writer: w, inventory: inventory, resources: resources, policy: policy}
	return w.BindClassOwners(profile, decision)
}

func (c *holderNativeClassOwner) IsInterfaceNil() bool { return c == nil }

// currentDecisionRead reports whether key is a holder DECISION key served by
// the revision-3 current-state read (R1 admission): only on the actual native
// writer, whose originals write the record. Profile keys and component-only
// owners keep their existing reads.
func (c *holderNativeClassOwner) currentDecisionRead(f *FinalityImport, key []byte) bool {
	// Amendment 1: profile keys are served by the profile link the same way.
	if c == nil || (!bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) && !bytes.HasPrefix(key, []byte(holderProfileKeyPrefix))) {
		return false
	}
	_, required, err := c.nativeHolderSuccessSource(f)
	return err == nil && required
}

func (c *holderNativeClassOwner) importer() (*FinalityImport, error) {
	if c == nil || c.writer == nil || c.writer.admission == nil {
		return nil, ErrHolderDecisionAdmission
	}
	w := c.writer
	f := w.admission.inputs().finality
	if f == nil || f.holderPrior == nil || w.admission.NativeHolderPolicy() == nil ||
		f.args.Classes[holderProfileKeyPrefix] != w.profile || f.args.Classes[HolderDecisionKeyPrefix] != w.decision {
		return nil, ErrHolderDecisionAdmission
	}
	if native, ok := c.inventory.(NativeHolderHistorySource); ok {
		if check.IfNil(native) || f.args.Source != native {
			return nil, ErrHolderDecisionAdmission
		}
	}
	return f, nil
}

// currentPromotion reads only the successful canonical native import's
// block-lifetime observation under the independent F2 reader lifetime lock.
// It cannot be populated through transaction data or an external receipt.
func (r *holderPriorReader) currentPromotion(header *HeaderTimeContext, key []byte) (holderCanonicalHead, bool, error) {
	if r == nil || header == nil {
		return holderCanonicalHead{}, false, ErrHolderDecisionAdmission
	}
	r.mut.RLock()
	defer r.mut.RUnlock()
	identity, shard := header.HeaderIdentity()
	if r.active == nil || shard != r.shard || !bytes.Equal(identity, r.active.executing) {
		return holderCanonicalHead{}, false, ErrHolderDecisionAdmission
	}
	items := r.active.promotions[string(key)]
	if len(items) == 0 {
		return holderCanonicalHead{}, false, nil
	}
	if len(items) != 1 {
		return holderCanonicalHead{}, false, ErrHolderDecisionAdmission
	}
	p := items[0]
	return holderCanonicalHead{version: bytes.Clone(p.version), commitment: bytes.Clone(p.commitment), origin: bytes.Clone(p.origin)}, true, nil
}

// firstPrior proves exact physical final and pending nonmembership in the
// same authenticated original native execution-parent system trie. This is
// only the local observation: accepted genesis, exclusive writer reachability
// and retained/restart history remain independent mandatory owners.
func (c *holderNativeClassOwner) firstPrior(f *FinalityImport, header *HeaderTimeContext, key []byte) (holderPriorObservation, error) {
	var none holderPriorObservation
	if f == nil || f.holderPrior == nil {
		return none, ErrHolderDecisionAdmission
	}
	reader := f.holderPrior
	records := &pendingFinalRecords{codec: reader.codec}
	keys := make([][]byte, 0, 2)
	for _, kind := range []string{"final", "pending"} {
		physical, err := records.key(kind, key)
		if err != nil {
			return none, err
		}
		keys = append(keys, physical)
	}
	prior, err := reader.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		for _, physical := range keys {
			value, _, e := tracker.RetrieveValue(physical)
			if e != nil {
				return e
			}
			if len(value) != 0 {
				return ErrHolderDecisionAdmission
			}
			if e = reader.requireNativeHolderItemNonmembership(tracker, physical); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	if err = reader.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	return prior, nil
}

func (c *holderNativeClassOwner) first(header *HeaderTimeContext, key []byte) error {
	f, err := c.importer()
	if err != nil || check.IfNil(c.inventory) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	prior, err := c.firstPrior(f, header, key)
	if err != nil {
		return err
	}
	if _, promoted, e := f.holderPrior.currentPromotion(header, key); e != nil || promoted {
		return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
	}
	// Revision 3: for a decision key, absence of any FINAL or pending head in
	// the selected committed state is the first record; ancestry is implied
	// by presence in committed state under the sole protected writer.
	if !c.currentDecisionRead(f, key) {
		if err = c.inventory.VerifyFirstHolderRecord(header, bytes.Clone(key), bytes.Clone(prior.predecessor), bytes.Clone(prior.root)); err != nil {
			return err
		}
	}
	after, err := c.firstPrior(f, header, key)
	if err != nil || !bytes.Equal(after.predecessor, prior.predecessor) || !bytes.Equal(after.root, prior.root) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	raw, digest, err := c.writer.admission.heads.final(key)
	if err != nil {
		return err
	}
	if len(raw) != 0 || len(digest) != 0 {
		return ErrHolderDecisionAdmission
	}
	// Recheck the exact pending slot inside the same original live journal,
	// without treating its absence as a historical proof.
	heads := c.writer.admission.heads
	pendingKey, err := heads.key("pending", key)
	if err != nil {
		return err
	}
	pending, err := heads.read(pendingKey)
	if err != nil {
		return err
	}
	if len(pending) != 0 {
		return ErrHolderDecisionAdmission
	}
	return nil
}

func (c *holderNativeClassOwner) VerifyHolderProfileFirst(header *HeaderTimeContext, holder []byte) error {
	if c == nil || !c.profile {
		return ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(c.writer.admission.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	key, err := codec.profileKey(holder)
	if err != nil {
		return err
	}
	return c.first(header, key)
}

func (c *holderNativeClassOwner) retained(header *HeaderTimeContext, key []byte, prior holderPriorObservation) (holderCanonicalHead, error) {
	var none holderCanonicalHead
	if len(prior.encoded) == 0 || len(prior.commitment) != 32 {
		return none, ErrHolderDecisionAdmission
	}
	expected, err := c.inventory.RetainedHolderRecord(header, bytes.Clone(key), bytes.Clone(prior.predecessor), bytes.Clone(prior.root))
	if err != nil {
		return none, err
	}
	fields, err := c.writer.admission.codec.unframe(prior.encoded, 5)
	if err != nil || !bytes.Equal(fields[0], key) || len(expected.Version) != 8 || len(expected.Origin) != 32 ||
		!bytes.Equal(fields[1], expected.Version) || !bytes.Equal(fields[4], expected.Origin) ||
		!bytes.Equal(prior.commitment, expected.Commitment) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return holderCanonicalHead{version: bytes.Clone(expected.Version), commitment: bytes.Clone(expected.Commitment), origin: bytes.Clone(expected.Origin)}, nil
}

// canonical resolves expected lineage from independent native history plus
// the actual successful current-block promotion (when present), then compares
// the current physical slot. Raw bytes are never an expected fact.
func (c *holderNativeClassOwner) canonical(header *HeaderTimeContext, key []byte) (holderCanonicalHead, []byte, error) {
	var none holderCanonicalHead
	f, err := c.importer()
	if err != nil || check.IfNil(c.inventory) {
		return none, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	// F2 authenticates the exact native predecessor FINAL path and any
	// in-block promotion before the independent historical observation.
	// The physical slot is only the candidate, never an expected fact.
	raw, digest, err := c.writer.admission.heads.final(key)
	if err != nil {
		return none, nil, err
	}
	prior, err := f.currentHolderLineage(header, key, raw, digest)
	if err != nil {
		return none, nil, err
	}
	current := c.currentDecisionRead(f, key)
	promoted, advanced, err := f.holderPrior.currentPromotion(header, key)
	if err != nil {
		return none, nil, err
	}
	var expected holderCanonicalHead
	if len(prior.encoded) == 0 {
		if !advanced || len(prior.commitment) != 0 {
			return none, nil, ErrHolderDecisionAdmission
		}
		if !current {
			if err = c.inventory.VerifyFirstHolderRecord(header, bytes.Clone(key), bytes.Clone(prior.predecessor), bytes.Clone(prior.root)); err != nil {
				return none, nil, err
			}
		}
	} else if current {
		// Revision 3: the retained head is the committed head itself; the
		// success read below binds it to its record and association.
		fields, e := c.writer.admission.codec.unframe(prior.encoded, 5)
		if e != nil || !bytes.Equal(fields[0], key) || len(fields[1]) != 8 || len(fields[4]) != 32 || len(prior.commitment) != 32 {
			return none, nil, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		expected = holderCanonicalHead{version: bytes.Clone(fields[1]), commitment: bytes.Clone(prior.commitment), origin: bytes.Clone(fields[4])}
	} else if expected, err = c.retained(header, key, prior); err != nil {
		return none, nil, err
	}
	if advanced {
		expected = promoted
	}
	if len(expected.version) != 8 || len(expected.commitment) != 32 || len(expected.origin) != 32 {
		return none, nil, ErrHolderDecisionAdmission
	}
	fields, err := c.writer.admission.codec.unframe(raw, 5)
	if err != nil || !bytes.Equal(fields[0], key) || !bytes.Equal(fields[1], expected.version) ||
		!bytes.Equal(fields[4], expected.origin) || !bytes.Equal(digest, expected.commitment) {
		return none, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	// Owner214: actual native holder FINAL reads require an independently
	// authenticated original-success association; the unit-only authority
	// models retain their existing component scope. Never derive the original
	// authority or a founding decision from the current raw profile/head.
	source, required, err := c.nativeHolderSuccessSource(f)
	if err != nil {
		return none, nil, err
	}
	if required {
		var read NativeHolderSuccessRead
		var profileAssociation nativeHolderSuccessAssociation
		e := verifyReadOnlyNativeState([]state.AccountsAdapter{f.args.Accounts}, func() error {
			var readErr error
			if current && bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) {
				// Amendment 1: the profile link, committed current state only.
				profileAssociation, readErr = f.currentHolderProfileSuccess(header, bytes.Clone(key), bytes.Clone(raw), bytes.Clone(digest))
				return readErr
			}
			if current {
				// Revision 3: committed current state only, no history.
				read, readErr = f.currentHolderDecisionSuccess(header, bytes.Clone(key), bytes.Clone(raw), bytes.Clone(digest))
				return readErr
			}
			read, readErr = source.ReadHolderSuccessAssociation(header, bytes.Clone(key), NativeHolderCanonicalHead{
				Version: bytes.Clone(expected.version), Commitment: bytes.Clone(expected.commitment), Origin: bytes.Clone(expected.origin),
			})
			if readErr != nil {
				// R-1: the factory reader classifies each cause at its
				// source; only a node-local one stops this node.
				return keepNodeLocalFault(readErr, ErrHolderDecisionAdmission)
			}
			return nil
		}, ErrHolderDecisionAdmission)
		if e != nil {
			return none, nil, e
		}
		if current && bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) {
			// The profile head carries no decision envelope or authority
			// purpose; its consumers read epoch, origin and commitment only.
			expected.certificateHash = bytes.Clone(profileAssociation.certificate)
			expected.requestDigest = bytes.Clone(profileAssociation.request)
			return c.finishCanonical(f, header, key, prior, raw, digest, expected)
		}
		codec, e := newHolderRecordCodec(c.writer.admission.codec, holderSyntheticFieldBytes)
		if e != nil {
			return none, nil, e
		}
		var association nativeHolderSuccessAssociation
		authority, e := codec.verifyHolderSuccessRead(key, raw, digest, expected.origin, read, f.args.SelfShardID, &association)
		if e != nil {
			return none, nil, e
		}
		expected.associationAuthority = &authority
		expected.decisionEnvelope = bytes.Clone(read.DecisionEnvelope)
		expected.certificateHash = bytes.Clone(association.certificate)
		expected.requestDigest = bytes.Clone(association.request)
	}
	return c.finishCanonical(f, header, key, prior, raw, digest, expected)
}

func (c *holderNativeClassOwner) finishCanonical(f *FinalityImport, header *HeaderTimeContext, key []byte,
	prior holderPriorObservation, raw, digest []byte, expected holderCanonicalHead) (holderCanonicalHead, []byte, error) {
	var none holderCanonicalHead
	// Independent history must not switch the selected native predecessor
	// or the live committed head during this same original operation.
	if err := f.holderPrior.recheckNativePrior(header, prior); err != nil {
		return none, nil, err
	}
	after, afterDigest, err := c.writer.admission.heads.final(key)
	if err != nil || !bytes.Equal(after, raw) || !bytes.Equal(afterDigest, digest) {
		return none, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return expected, bytes.Clone(raw), nil
}

func (c *holderNativeClassOwner) CurrentHolderFinalProfile(header *HeaderTimeContext, holder []byte) (holderFinalProfileState, error) {
	var none holderFinalProfileState
	if c == nil || !c.profile {
		return none, ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(c.writer.admission.codec, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	key, err := codec.profileKey(holder)
	if err != nil {
		return none, err
	}
	expected, raw, err := c.canonical(header, key)
	if err != nil {
		return none, err
	}
	epoch, err := codec.profileEnvelope(key, raw)
	if err != nil {
		return none, err
	}
	return holderFinalProfileState{controlEpoch: epoch, origin: expected.origin, commitment: expected.commitment}, nil
}

func (c *holderNativeClassOwner) CurrentHolderFinalState(header *HeaderTimeContext, view HolderDecisionView) (holderFinalReadState, error) {
	var none holderFinalReadState
	if c == nil || c.profile || !knownHolderDecisionClass(view.Class) {
		return none, ErrHolderDecisionAdmission
	}
	a := c.writer.admission
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	key, err := HolderDecisionKey(view.Class, view.Token, view.Holder)
	if err != nil || !bytes.Equal(key, view.Key) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	expected, raw, err := c.canonical(header, key)
	if err != nil {
		return none, err
	}
	record, err := codec.decisionEnvelope(view.Class, view.Token, view.Holder, raw)
	if err != nil || record.identity.cebEpoch != view.CEBEpoch {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	cebHash, dependencyHash, err := a.args.Dependencies.VerifyCurrentEpoch(view.Token, view.CEBEpoch)
	if err != nil || !bytes.Equal(cebHash, view.CEBHash) || !bytes.Equal(dependencyHash, view.DependencyHash) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	current, err := a.args.Dependencies.current.resolve(view.Token, view.CEBEpoch, cebHash)
	if err != nil {
		return none, err
	}
	ceb, err := decodeCEB(a.codec, current.body)
	if err != nil {
		return none, err
	}
	material, err := a.currentHolderAuthorityMaterial(current, ceb, view.Class)
	if err != nil || len(material.version) != 8 || binary.BigEndian.Uint64(material.version) != record.authority {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	var original NativeHolderOriginAuthority
	if f, e := c.importer(); e == nil && c.currentDecisionRead(f, key) {
		// Revision 3: the origin authority is the one decoded from the
		// revision-2 association the record binds to this head (canonical).
		if expected.associationAuthority == nil {
			return none, ErrHolderDecisionAdmission
		}
		original = *expected.associationAuthority
	} else {
		original, err = c.inventory.HolderDecisionOriginAuthority(header, bytes.Clone(key), NativeHolderCanonicalHead{
			Version: bytes.Clone(expected.version), Commitment: bytes.Clone(expected.commitment), Origin: bytes.Clone(expected.origin),
		})
	}
	if err != nil {
		// R-1: the factory reader classifies each cause at its source; only
		// a node-local one stops this node. Checked before any comparison
		// of the (then empty) authority.
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if expected.associationAuthority != nil && !sameHolderOriginAuthority(*expected.associationAuthority, original) {
		return none, ErrHolderDecisionAdmission
	}
	originalAuthority := cebAuthority{purpose: original.Purpose, setID: original.SetID, version: original.Version, hash: original.Hash}
	if err != nil || !holderAuthorityBodyMatches(material, originalAuthority) || !bytes.Equal(original.CEBHash, cebHash) || !bytes.Equal(original.DependencyHash, dependencyHash) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	out := holderFinalReadState{version: record.version, controlEpoch: record.identity.holderControlEpoch,
		authority: cebAuthority{purpose: bytes.Clone(material.role), setID: bytes.Clone(material.id), version: record.authority, hash: bytes.Clone(material.hash)},
		origin:    expected.origin, commitment: expected.commitment, role: string(material.role), fieldBytes: holderSyntheticFieldBytes}
	if expected.associationAuthority != nil {
		out.decisionEnvelope = bytes.Clone(expected.decisionEnvelope)
		out.certificateHash = bytes.Clone(expected.certificateHash)
		out.requestDigest = bytes.Clone(expected.requestDigest)
	}
	if view.Class == HolderEligibilityDecision && !check.IfNil(c.policy) {
		policy, e := c.policy.SourceMustRemainEligible(header, bytes.Clone(view.Token), view.CEBEpoch, bytes.Clone(cebHash))
		if e != nil {
			return none, e
		}
		out.sourceMustRemainEligible = &policy
	}
	return out, nil
}

// Admission of the sole private registered class follows the original host's
// exact verified operation-local permit. A generic FinalityImport.Stage
// still refuses at the outer registered class. This participant cannot
// acquire a proof, authority, price or original operation independently.
func (c *holderNativeClassOwner) Admit(key []byte, version uint64, predecessor, body []byte) error {
	if _, err := c.importer(); err != nil || check.IfNil(c.inventory) || check.IfNil(c.resources) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	class := &c.writer.decision.registeredHolderClass
	if c.profile {
		class = &c.writer.profile.registeredHolderClass
	}
	return class.validate(key, version, predecessor, body)
}

func (c *holderNativeClassOwner) FinalizationGas(length, registered int) uint64 {
	if c == nil || check.IfNil(c.resources) {
		return 0
	}
	return c.resources.HolderFinalizationGas(length, registered)
}

// VerifyPromotion is called only by the original importer after native F3
// canonical origin/result authentication, inside its import journal. Match
// the exact native workset member, pending candidate and canonical context;
// accepted-history retention remains its independently owned requirement.
func (c *holderNativeClassOwner) VerifyPromotion(key []byte, version uint64, predecessor, body []byte) error {
	f, err := c.importer()
	if err != nil || check.IfNil(c.inventory) || len(f.canonical) != 32 || len(f.evidence) != 32 {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	origin, evidence := bytes.Clone(f.canonical), bytes.Clone(f.evidence)
	encoded, err := f.records.encode(pendingFinalCandidate{key: key, version: version, predecessor: predecessor, body: body, origin: origin})
	if err != nil {
		return err
	}
	// Preserve the native importer's exact already-final replay path; its
	// existing subsequent check verifies the compacted registration.
	final, _, err := f.records.final(key)
	if err != nil {
		return err
	}
	if bytes.Equal(encoded, final) {
		return c.inventory.VerifyHolderPromotion(bytes.Clone(key), version, bytes.Clone(predecessor), bytes.Clone(body), origin, evidence)
	}
	pending, err := f.get("pending", key)
	if err != nil || !bytes.Equal(encoded, pending) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	digest := f.args.Hasher.Compute(string(encoded))
	member, err := f.get(finalityWorkKind, origin, digest)
	if err != nil || !bytes.Equal(member, key) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	items, err := f.records.originItems(origin)
	if err != nil {
		return err
	}
	count := 0
	for _, item := range items {
		if bytes.Equal(item, digest) {
			count++
		}
	}
	if count != 1 {
		return ErrHolderDecisionAdmission
	}
	return c.inventory.VerifyHolderPromotion(bytes.Clone(key), version, bytes.Clone(predecessor), bytes.Clone(body), origin, evidence)
}

// VerifyHolderProfileComposition consumes the actual F07-admitted request in
// the same original importer-locked operation. Independently prove first or
// current for BOTH logical records, exact CAS and the whole resource reserve.
func (c *holderNativeClassOwner) VerifyHolderProfileComposition(profile holderFinalProfileOwner, view HolderDecisionView,
	origin, profileFinal, decisionFinal, body, certificate []byte) error {
	return c.verifyHolderProfileComposition(profile, view, origin, profileFinal, decisionFinal, body, certificate, nil, nil)
}

// The only actual registered owner passes its reserved costs to the original
// operation-local host; the charge callback must consume exactly this vector.
func (c *holderNativeClassOwner) verifyHolderProfileComposition(profile holderFinalProfileOwner, view HolderDecisionView,
	origin, profileFinal, decisionFinal, body, certificate []byte, costs *[]uint64, executionGas *uint64) error {
	f, err := c.importer()
	if err != nil || c.profile || check.IfNil(c.inventory) || check.IfNil(c.resources) ||
		profile != c.writer.profileOwner || len(certificate) == 0 {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	a := c.writer.admission
	in := a.inputs()
	if check.IfNil(in.source) {
		return ErrHolderDecisionAdmission
	}
	header, err := in.source.EvaluatedHeaderTimeContext()
	if err != nil || header == nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	identity, shard := header.HeaderIdentity()
	if shard != f.args.SelfShardID || !bytes.Equal(identity, origin) {
		return ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	pk, err := codec.profileKey(view.Holder)
	if err != nil {
		return err
	}
	dk, err := HolderDecisionKey(view.Class, view.Token, view.Holder)
	if err != nil || !bytes.Equal(dk, view.Key) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	lengths := make([]int, 0, 2)
	if len(profileFinal) == 0 {
		if err = c.first(header, pk); err != nil {
			return err
		}
		pbody, e := codec.profileBody(0)
		if e != nil {
			return e
		}
		encoded, e := f.records.encode(pendingFinalCandidate{key: pk, version: 1, body: pbody, origin: origin})
		if e != nil {
			return e
		}
		lengths = append(lengths, len(encoded))
	} else {
		_, actual, e := c.canonical(header, pk)
		if e != nil || !bytes.Equal(actual, profileFinal) {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
	}
	if len(decisionFinal) == 0 {
		if view.Version != 1 || len(view.Predecessor) != 0 {
			return ErrHolderDecisionAdmission
		}
		if err = c.first(header, dk); err != nil {
			return err
		}
	} else {
		prior, actual, e := c.canonical(header, dk)
		if e != nil || !bytes.Equal(actual, decisionFinal) || !bytes.Equal(prior.commitment, view.Predecessor) ||
			binary.BigEndian.Uint64(prior.version) == ^uint64(0) || binary.BigEndian.Uint64(prior.version)+1 != view.Version {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
	}
	// On the actual classified authority path, the original class consumes
	// precisely the verified certificate/CEB observation of this admission.
	// This is operation-local only: original transaction/result association
	// and retention are independently owned and never inferred here.
	if authority, native := in.authority.(*HolderNativeWriter); native {
		if authority != c.writer || !view.verifiedAuthority.matches(codec, view, origin, body, certificate) {
			return ErrHolderDecisionAdmission
		}
	}
	encoded, err := f.records.encode(pendingFinalCandidate{key: dk, version: view.Version, predecessor: view.Predecessor, body: body, origin: origin})
	if err != nil {
		return err
	}
	lengths = append(lengths, len(encoded))
	items, err := f.records.originItems(origin)
	if err != nil || len(lengths) > f.maxItems-len(items) {
		return keepNodeLocalFault(err, ErrFinalityImport)
	}
	quote := holderNativeResourceQuote{lengths: lengths, registered: len(items), costs: make([]uint64, len(lengths))}
	for i, length := range lengths {
		gas := c.resources.HolderFinalizationGas(length, len(items)+i)
		if gas == 0 || gas > ^uint64(0)-quote.total {
			return ErrHolderDecisionAdmission
		}
		quote.costs[i] = gas
		quote.total += gas
	}
	// The real resource source observes an owned detached exact quote.
	// Its read-only admission cannot rewrite the costs used by the payer.
	reserved := holderNativeResourceQuote{
		lengths: append([]int(nil), quote.lengths...), costs: append([]uint64(nil), quote.costs...),
		registered: quote.registered, total: quote.total,
	}
	if native, actual := in.authority.(*HolderNativeWriter); actual {
		source, required, e := c.nativeHolderSuccessSource(f)
		resource, qualified := c.resources.(holderNativeOriginalResourceOwner)
		if e != nil || !required || check.IfNil(source) || !qualified || check.IfNil(resource) || native != c.writer {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		reserved.associationKeyBytes = holderSuccessKeyBytes
		reserved.associationValueBytes = holderSuccessValueBytes
		if len(profileFinal) == 0 {
			reserved.associationValueBytes = holderSuccessProfileValueBytes
		}
		reserved.bindingKeyBytes = holderBindingKeyBytes
		reserved.bindingValueBytes = holderBindingValueBytes
		if len(profileFinal) == 0 {
			// Amendment 1 P-6: a founding original also writes the link.
			reserved.bindingKeyBytes += holderProfileBindingKeyBytes
			reserved.bindingValueBytes += holderProfileBindingValueBytes
		}
		// No numeric tariff, aggregate retention or pressure operand is
		// selected by these structural sizes.
		associationQuote := reserved
		associationQuote.lengths = append([]int(nil), reserved.lengths...)
		associationQuote.costs = append([]uint64(nil), reserved.costs...)
		gas, e := resource.HolderOriginalExecutionGas(header, view.clone(), associationQuote)
		if e != nil {
			return e
		}
		if gas == 0 || gas > ^uint64(0)-reserved.total {
			return ErrHolderDecisionAdmission
		}
		reserved.originalExecutionGas = gas
		// A prior resource callback cannot rewrite the subsequent quote.
		associationQuote = reserved
		associationQuote.lengths = append([]int(nil), reserved.lengths...)
		associationQuote.costs = append([]uint64(nil), reserved.costs...)
		if err = resource.VerifyHolderSuccessReserve(header, view.clone(), associationQuote); err != nil {
			return err
		}
	}
	if err = c.resources.VerifyHolderWriteReserve(header, view.clone(), reserved); err != nil {
		return err
	}
	if costs != nil {
		*costs = quote.costs
	}
	if executionGas != nil {
		*executionGas = reserved.originalExecutionGas
	}
	return nil
}

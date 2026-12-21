package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// Entry 254 R1 admission (R1_ADMISSION.md, revision 3): SYNTHETIC,
// experimental. One immutable record per original holder decision, written
// in the same original rollbackOperation as the revision-2 association, that
// binds the decision's committed head to its origin and to the exact
// revision-2 association. It lets current-final reads, supersession and
// origin authority use committed current state only. It is not an index, a
// scan, an authority, a certificate or a proof of canonical finality.
//
// The byte sizes are measured on the real codec (A-2, entry 254 R2) by
// TestQualClaudeR1HolderBindingMeasuredSize.
const (
	holderBindingKind       = "holderBinding"
	holderBindingKeyBytes   = 64
	holderBindingValueBytes = 175
	holderBindingVersion    = 1
	// Amendment 1 (R1_ADMISSION_AMENDMENT_1.md, P-1/P-2), SYNTHETIC: the
	// profile link, a separate kind keyed by the profile commitment P, the
	// same layout with version byte 2 and the founding decision commitment
	// D as its first data field. Sizes measured by
	// TestQualClaudeR1ProfileLinkMeasuredSize.
	holderProfileBindingKind       = "holderProfileBinding"
	holderProfileBindingKeyBytes   = 71
	holderProfileBindingValueBytes = 175
	holderProfileBindingVersion    = 2
)

// nativeHolderSuccessBinding is decoded DATA only.
type nativeHolderSuccessBinding struct {
	commitment                      []byte
	version                         uint64
	origin                          []byte
	originNonce, originHeaderTimeMs uint64
	shard                           uint32
	worksetDigest                   []byte
	associationDigest               []byte
}

func (c *holderRecordCodec) bindingKey(kind string, width int, commitment []byte) ([]byte, error) {
	if c == nil || len(commitment) != 32 {
		return nil, ErrHolderDecisionAdmission
	}
	f, err := c.frame(commitment)
	if err != nil {
		return nil, err
	}
	key := append([]byte(pendingFinalPrefix+kind+"@"), f...)
	if len(key) != width {
		return nil, ErrHolderDecisionAdmission
	}
	return key, nil
}

func (c *holderRecordCodec) holderBindingKey(commitment []byte) ([]byte, error) {
	return c.bindingKey(holderBindingKind, holderBindingKeyBytes, commitment)
}

// holderProfileBindingKey is the P-1 profile link key, keyed by P.
func (c *holderRecordCodec) holderProfileBindingKey(profileCommitment []byte) ([]byte, error) {
	return c.bindingKey(holderProfileBindingKind, holderProfileBindingKeyBytes, profileCommitment)
}

func (c *holderRecordCodec) encodeBinding(versionByte byte, width int, b nativeHolderSuccessBinding) ([]byte, error) {
	if c == nil || len(b.commitment) != 32 || b.version == 0 || len(b.origin) != 32 ||
		len(b.worksetDigest) != 32 || len(b.associationDigest) != 32 {
		return nil, ErrHolderDecisionAdmission
	}
	value, err := c.frame([]byte{versionByte}, b.commitment, binary.BigEndian.AppendUint64(nil, b.version), b.origin,
		binary.BigEndian.AppendUint64(nil, b.originNonce), binary.BigEndian.AppendUint64(nil, b.originHeaderTimeMs),
		binary.BigEndian.AppendUint32(nil, b.shard), b.worksetDigest, b.associationDigest)
	if err != nil || len(value) != width {
		return nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return value, nil
}

func (c *holderRecordCodec) decodeBinding(versionByte byte, width int, raw []byte) (nativeHolderSuccessBinding, error) {
	var none nativeHolderSuccessBinding
	if c == nil || len(raw) != width {
		return none, ErrHolderDecisionAdmission
	}
	f, err := c.fields(raw, 9)
	if err != nil || !bytes.Equal(f[0], []byte{versionByte}) || len(f[2]) != 8 || len(f[4]) != 8 ||
		len(f[5]) != 8 || len(f[6]) != 4 {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	b := nativeHolderSuccessBinding{commitment: bytes.Clone(f[1]), version: binary.BigEndian.Uint64(f[2]),
		origin: bytes.Clone(f[3]), originNonce: binary.BigEndian.Uint64(f[4]), originHeaderTimeMs: binary.BigEndian.Uint64(f[5]),
		shard: binary.BigEndian.Uint32(f[6]), worksetDigest: bytes.Clone(f[7]), associationDigest: bytes.Clone(f[8])}
	encoded, err := c.encodeBinding(versionByte, width, b)
	if err != nil || !bytes.Equal(raw, encoded) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return b, nil
}

func (c *holderRecordCodec) encodeHolderBinding(b nativeHolderSuccessBinding) ([]byte, error) {
	return c.encodeBinding(holderBindingVersion, holderBindingValueBytes, b)
}

func (c *holderRecordCodec) decodeHolderBinding(raw []byte) (nativeHolderSuccessBinding, error) {
	return c.decodeBinding(holderBindingVersion, holderBindingValueBytes, raw)
}

// The profile link's commitment field is the founding decision commitment
// D; its version field is the profile version (always 1).
func (c *holderRecordCodec) encodeHolderProfileLink(b nativeHolderSuccessBinding) ([]byte, error) {
	if b.version != 1 {
		return nil, ErrHolderDecisionAdmission
	}
	return c.encodeBinding(holderProfileBindingVersion, holderProfileBindingValueBytes, b)
}

func (c *holderRecordCodec) decodeHolderProfileLink(raw []byte) (nativeHolderSuccessBinding, error) {
	b, err := c.decodeBinding(holderProfileBindingVersion, holderProfileBindingValueBytes, raw)
	if err != nil {
		return b, err
	}
	if b.version != 1 {
		return nativeHolderSuccessBinding{}, ErrHolderDecisionAdmission
	}
	return b, nil
}

// holderWorksetDigest is H over the ordered origin manifest item digests,
// exactly the members readHolderSuccessWorkset checks (fixed 32-byte items,
// so the concatenation is unambiguous).
func (c *holderRecordCodec) holderWorksetDigest(manifest [][]byte) ([]byte, error) {
	if c == nil || len(manifest) == 0 {
		return nil, ErrHolderDecisionAdmission
	}
	joined := make([]byte, 0, 32*len(manifest))
	for _, item := range manifest {
		if len(item) != 32 {
			return nil, ErrHolderDecisionAdmission
		}
		joined = append(joined, item...)
	}
	return c.native.hasher.Compute(string(joined)), nil
}

// writeHolderSuccessBinding writes the revision-3 record right after the
// revision-2 association and its readback, in the same withWrite of the same
// original rollbackOperation. The workset digest covers the origin manifest
// up to and including this decision's own item: later originals of the same
// origin block may append to the manifest, never change this prefix, so
// promotion recomputes exactly the same digest from the same locators.
func writeHolderSuccessBinding(f *FinalityImport, a *HolderDecisionAdmission, d *holderNativeSuccessDraft,
	origin []byte, prefix [][]byte, decisionDigest []byte) error {
	if f == nil || a == nil || d == nil || len(d.commitment) != 32 || !bytes.Equal(d.commitment, decisionDigest) {
		return ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	workset, err := codec.holderWorksetDigest(prefix)
	if err != nil {
		return err
	}
	// The origin's coordinates come from the evaluated header context of the
	// executing block, the one typed time route of the executing-block
	// consumers (holderNativeWriter stageNativeHolderProfileDecision): bound
	// to the executing hash and this shard, read under its lease.
	source := a.inputs().source
	if check.IfNil(source) {
		return ErrHolderDecisionAdmission
	}
	context, err := source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	if context == nil {
		return ErrHolderDecisionAdmission
	}
	identity, contextShard := context.HeaderIdentity()
	if contextShard != f.args.SelfShardID || !bytes.Equal(identity, origin) {
		return ErrHolderDecisionAdmission
	}
	_, _, originNonce, _, err := context.ExecutionCoordinates()
	if err != nil {
		return err
	}
	at, err := context.Milliseconds()
	if err != nil {
		return err
	}
	value, err := codec.encodeHolderBinding(nativeHolderSuccessBinding{commitment: d.commitment, version: d.version,
		origin: origin, originNonce: originNonce, originHeaderTimeMs: uint64(at), shard: d.original.destinationShard,
		worksetDigest: workset, associationDigest: codec.native.hasher.Compute(string(d.value))})
	if err != nil {
		return err
	}
	key, err := codec.holderBindingKey(d.commitment)
	if err != nil {
		return err
	}
	// Immutable absence and exact readback, the revision-2 rule.
	before, err := f.records.read(key)
	if err != nil || len(before) != 0 {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	account, err := a.codec.state.systemAccount()
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(bytes.Clone(key), bytes.Clone(value)); err != nil {
		return err
	}
	if err = a.codec.state.accounts.SaveAccount(account); err != nil {
		return err
	}
	after, err := f.records.read(key)
	if err != nil || !bytes.Equal(after, value) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if len(d.profile) == 0 {
		return nil
	}
	// Amendment 1: the founding original also writes the profile link,
	// keyed by P, binding the same origin, workset prefix and association.
	if len(d.profile) != 32 || len(prefix) < 2 || !bytes.Equal(prefix[len(prefix)-2], d.profile) {
		return ErrHolderDecisionAdmission
	}
	link, err := codec.encodeHolderProfileLink(nativeHolderSuccessBinding{commitment: d.commitment, version: 1,
		origin: origin, originNonce: originNonce, originHeaderTimeMs: uint64(at), shard: d.original.destinationShard,
		worksetDigest: workset, associationDigest: codec.native.hasher.Compute(string(d.value))})
	if err != nil {
		return err
	}
	linkKey, err := codec.holderProfileBindingKey(d.profile)
	if err != nil {
		return err
	}
	return writeImmutableHolderRecord(f, a, linkKey, link)
}

func writeImmutableHolderRecord(f *FinalityImport, a *HolderDecisionAdmission, key, value []byte) error {
	before, err := f.records.read(key)
	if err != nil || len(before) != 0 {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	account, err := a.codec.state.systemAccount()
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(bytes.Clone(key), bytes.Clone(value)); err != nil {
		return err
	}
	if err = a.codec.state.accounts.SaveAccount(account); err != nil {
		return err
	}
	after, err := f.records.read(key)
	if err != nil || !bytes.Equal(after, value) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return nil
}

// readHolderBinding reads and decodes the revision-3 record of commitment
// from current committed state. A missing record is a deterministic refusal
// (every node holds the same state); a store failure keeps its node-local
// class; a malformed record is a deterministic refusal.
func readHolderBinding(records *pendingFinalRecords, codec *holderRecordCodec, commitment []byte) (nativeHolderSuccessBinding, error) {
	var none nativeHolderSuccessBinding
	if records == nil || codec == nil {
		return none, ErrHolderDecisionAdmission
	}
	key, err := codec.holderBindingKey(commitment)
	if err != nil {
		return none, err
	}
	raw, err := records.read(key)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if len(raw) == 0 {
		return none, ErrHolderDecisionAdmission
	}
	b, err := codec.decodeHolderBinding(raw)
	if err != nil || !bytes.Equal(b.commitment, commitment) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return b, nil
}

// verifyHolderBindingAtPromotion recomputes the workset digest from the
// origin locators still present in current state (they are cleared only by
// this promotion) and requires the record to bind exactly the promoted head
// and the current revision-2 association.
func verifyHolderBindingAtPromotion(f *FinalityImport, codec *holderRecordCodec, candidate pendingFinalCandidate, commitment []byte) error {
	if f == nil || f.records == nil || codec == nil {
		return ErrHolderDecisionAdmission
	}
	b, err := readHolderBinding(f.records, codec, commitment)
	if err != nil {
		return err
	}
	if b.version != candidate.version || !bytes.Equal(b.origin, candidate.origin) || b.shard != f.args.SelfShardID {
		return ErrHolderDecisionAdmission
	}
	associationKey, err := codec.holderSuccessKey(commitment)
	if err != nil {
		return err
	}
	association, err := f.records.read(associationKey)
	if err != nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if len(association) == 0 || !bytes.Equal(codec.native.hasher.Compute(string(association)), b.associationDigest) {
		return ErrHolderDecisionAdmission
	}
	manifest, err := f.records.originItems(candidate.origin)
	if err != nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	end := uniqueManifestIndex(manifest, commitment)
	if end < 0 {
		return ErrHolderDecisionAdmission
	}
	workset, err := codec.holderWorksetDigest(manifest[:end+1])
	if err != nil || !bytes.Equal(workset, b.worksetDigest) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return nil
}

// currentHolderDecisionSuccess is the revision-3 current-state read for a
// holder DECISION head (R1 admission §3; R-7, G-4). It reads the record and
// the revision-2 association at the selected prior root, which is current
// committed state, never an origin or other historical root, and binds
// both to the exact head. No history walk. Fail closed (A-4): a missing
// record or association is a deterministic refusal (every node holds the
// same committed state, including heads that predate the record: option
// (i)); a store failure keeps its node-local class; a mismatch is a
// deterministic refusal. Profile heads are not served here.
func (f *FinalityImport) currentHolderDecisionSuccess(header *HeaderTimeContext, key, encoded, commitment []byte) (NativeHolderSuccessRead, error) {
	var none NativeHolderSuccessRead
	if f == nil || f.holderPrior == nil || header == nil || !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) ||
		len(encoded) == 0 || !bytes.Equal(f.args.Hasher.Compute(string(encoded)), commitment) {
		return none, ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(f.holderPrior.codec, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	head, err := codec.fields(encoded, 5)
	if err != nil || !bytes.Equal(head[0], key) || len(head[1]) != 8 || len(head[4]) != 32 {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	bindingKey, err := codec.holderBindingKey(commitment)
	if err != nil {
		return none, err
	}
	associationKey, err := codec.holderSuccessKey(commitment)
	if err != nil {
		return none, err
	}
	var rawBinding, association []byte
	prior, err := f.holderPrior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		var e error
		if rawBinding, _, e = tracker.RetrieveValue(bindingKey); e != nil {
			return e
		}
		association, _, e = tracker.RetrieveValue(associationKey)
		return e
	})
	if err != nil {
		return none, err
	}
	if len(rawBinding) == 0 || len(association) == 0 {
		return none, ErrHolderDecisionAdmission
	}
	b, err := codec.decodeHolderBinding(rawBinding)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(b.commitment, commitment) || b.version != binary.BigEndian.Uint64(head[1]) || !bytes.Equal(b.origin, head[4]) ||
		b.shard != f.args.SelfShardID || !bytes.Equal(codec.native.hasher.Compute(string(association)), b.associationDigest) {
		return none, ErrHolderDecisionAdmission
	}
	read := NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(encoded), Association: bytes.Clone(association)}
	if _, err = codec.verifyHolderSuccessRead(key, encoded, commitment, head[4], read, f.args.SelfShardID); err != nil {
		return none, err
	}
	if err = f.holderPrior.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	return read, nil
}

// uniqueManifestIndex is the index of item in the ordered manifest, or -1 if
// it is absent or occurs more than once (W-1: a duplicated member cannot
// select a prefix).
func uniqueManifestIndex(manifest [][]byte, item []byte) int {
	at := -1
	for i, member := range manifest {
		if bytes.Equal(member, item) {
			if at >= 0 {
				return -1
			}
			at = i
		}
	}
	return at
}

// checkHolderProfileLink applies the amendment-1 checks (P-3 to P-5) to a
// profile link read for profile head (version, origin) with commitment P,
// given the association at holderSuccess@D and the decision record at
// holderBinding@D read from the same state. Every failure is deterministic.
func checkHolderProfileLink(codec *holderRecordCodec, self uint32, profile []byte, version uint64, origin []byte,
	rawLink, association, rawDecision []byte) (nativeHolderSuccessBinding, nativeHolderSuccessAssociation, error) {
	var none nativeHolderSuccessBinding
	var noneA nativeHolderSuccessAssociation
	if len(rawLink) == 0 || len(association) == 0 || len(rawDecision) == 0 {
		return none, noneA, ErrHolderDecisionAdmission
	}
	link, err := codec.decodeHolderProfileLink(rawLink)
	if err != nil {
		return none, noneA, err
	}
	if link.version != version || !bytes.Equal(link.origin, origin) || link.shard != self ||
		!bytes.Equal(codec.native.hasher.Compute(string(association)), link.associationDigest) {
		return none, noneA, ErrHolderDecisionAdmission
	}
	s, err := codec.decodeHolderSuccess(association)
	if err != nil || !bytes.Equal(s.profile, profile) || s.destinationShard != self {
		return none, noneA, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	// P-4: the founding decision's own record binds the same facts.
	decision, err := codec.decodeHolderBinding(rawDecision)
	if err != nil || !bytes.Equal(decision.commitment, link.commitment) || !bytes.Equal(decision.origin, link.origin) ||
		!bytes.Equal(decision.worksetDigest, link.worksetDigest) || !bytes.Equal(decision.associationDigest, link.associationDigest) {
		return none, noneA, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return link, s, nil
}

// verifyHolderProfileLinkAtPromotion (P-7): before the locators are cleared,
// the profile item's link must bind the candidate, the current association
// and decision record, and the workset prefix recomputed from the current
// origin manifest, in which the profile item immediately precedes D.
func verifyHolderProfileLinkAtPromotion(f *FinalityImport, codec *holderRecordCodec, candidate pendingFinalCandidate, profile []byte) error {
	if f == nil || f.records == nil || codec == nil {
		return ErrHolderDecisionAdmission
	}
	linkKey, err := codec.holderProfileBindingKey(profile)
	if err != nil {
		return err
	}
	rawLink, err := f.records.read(linkKey)
	if err != nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if len(rawLink) == 0 {
		return ErrHolderDecisionAdmission
	}
	peek, err := codec.decodeHolderProfileLink(rawLink)
	if err != nil {
		return err
	}
	read := func(key []byte, e error) ([]byte, error) {
		if e != nil {
			return nil, e
		}
		v, e := f.records.read(key)
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		return v, nil
	}
	association, err := read(codec.holderSuccessKey(peek.commitment))
	if err != nil {
		return err
	}
	rawDecision, err := read(codec.holderBindingKey(peek.commitment))
	if err != nil {
		return err
	}
	link, _, err := checkHolderProfileLink(codec, f.args.SelfShardID, profile, candidate.version, candidate.origin, rawLink, association, rawDecision)
	if err != nil {
		return err
	}
	manifest, err := f.records.originItems(candidate.origin)
	if err != nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	at, end := uniqueManifestIndex(manifest, profile), uniqueManifestIndex(manifest, link.commitment)
	if at < 0 || end != at+1 {
		return ErrHolderDecisionAdmission
	}
	workset, err := codec.holderWorksetDigest(manifest[:end+1])
	if err != nil || !bytes.Equal(workset, link.worksetDigest) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return nil
}

// currentHolderProfileSuccess is the amendment-1 current read of a holder
// PROFILE head (P-3 to P-5; R-7, G-4): the link, the association and the
// founding decision's record, all at the selected prior root (current
// committed state). No history walk and no founding envelope.
func (f *FinalityImport) currentHolderProfileSuccess(header *HeaderTimeContext, key, encoded, profile []byte) (nativeHolderSuccessAssociation, error) {
	var none nativeHolderSuccessAssociation
	if f == nil || f.holderPrior == nil || header == nil || !bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) ||
		len(encoded) == 0 || !bytes.Equal(f.args.Hasher.Compute(string(encoded)), profile) {
		return none, ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(f.holderPrior.codec, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	head, err := codec.fields(encoded, 5)
	if err != nil || !bytes.Equal(head[0], key) || len(head[1]) != 8 || len(head[4]) != 32 {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	linkKey, err := codec.holderProfileBindingKey(profile)
	if err != nil {
		return none, err
	}
	var rawLink, association, rawDecision []byte
	prior, err := f.holderPrior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		var e error
		if rawLink, _, e = tracker.RetrieveValue(linkKey); e != nil || len(rawLink) == 0 {
			return e
		}
		link, e := codec.decodeHolderProfileLink(rawLink)
		if e != nil {
			rawLink = nil
			return nil
		}
		associationKey, e := codec.holderSuccessKey(link.commitment)
		if e != nil {
			return e
		}
		decisionKey, e := codec.holderBindingKey(link.commitment)
		if e != nil {
			return e
		}
		if association, _, e = tracker.RetrieveValue(associationKey); e != nil {
			return e
		}
		rawDecision, _, e = tracker.RetrieveValue(decisionKey)
		return e
	})
	if err != nil {
		return none, err
	}
	_, s, err := checkHolderProfileLink(codec, f.args.SelfShardID, profile, binary.BigEndian.Uint64(head[1]), head[4],
		rawLink, association, rawDecision)
	if err != nil {
		return none, err
	}
	if err = f.holderPrior.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	return s, nil
}

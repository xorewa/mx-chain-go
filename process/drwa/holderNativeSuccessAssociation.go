package drwa

import (
	"bytes"
	"encoding/binary"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// Owner214: private semantic association for the two synthetic holder classes.
// It is not an authority, a transaction proof, or a canonical result.
const (
	holderSuccessAssociationKind   = "holderSuccess"
	holderSuccessKeyBytes          = 64
	holderSuccessValueBytes        = 265
	holderSuccessProfileValueBytes = 297
)

// nativeHolderSuccessAssociation is decoded DATA only. The actual originating
// operation and retained native result must independently establish every fact.
type nativeHolderSuccessAssociation struct {
	original, profile, request, certificate []byte
	sourceShard, destinationShard           uint32
	authority                               NativeHolderOriginAuthority
}

func (c *holderRecordCodec) holderSuccessKey(decisionCommitment []byte) ([]byte, error) {
	if c == nil || len(decisionCommitment) != 32 {
		return nil, ErrHolderDecisionAdmission
	}
	f, err := c.frame(decisionCommitment)
	if err != nil {
		return nil, err
	}
	key := append([]byte(pendingFinalPrefix+holderSuccessAssociationKind+"@"), f...)
	return key, nil
}

func (c *holderRecordCodec) encodeHolderSuccess(s nativeHolderSuccessAssociation) ([]byte, error) {
	if c == nil || len(s.original) != 32 || (len(s.profile) != 0 && len(s.profile) != 32) ||
		len(s.request) != 32 || len(s.certificate) != 32 || len(s.authority.SetID) != 32 ||
		len(s.authority.Hash) != 32 || len(s.authority.CEBHash) != 32 || len(s.authority.DependencyHash) != 32 {
		return nil, ErrHolderDecisionAdmission
	}
	value, err := c.frame([]byte{1}, s.original,
		binary.BigEndian.AppendUint32(nil, s.sourceShard), binary.BigEndian.AppendUint32(nil, s.destinationShard),
		s.profile, s.request, s.certificate, s.authority.SetID,
		binary.BigEndian.AppendUint64(nil, s.authority.Version), s.authority.Hash,
		s.authority.CEBHash, s.authority.DependencyHash)
	if err != nil || len(value) != holderSuccessValueBytes+len(s.profile) {
		return nil, ErrHolderDecisionAdmission
	}
	return value, nil
}

func (c *holderRecordCodec) decodeHolderSuccess(raw []byte) (nativeHolderSuccessAssociation, error) {
	var none nativeHolderSuccessAssociation
	if c == nil || (len(raw) != holderSuccessValueBytes && len(raw) != holderSuccessProfileValueBytes) {
		return none, ErrHolderDecisionAdmission
	}
	f, err := c.fields(raw, 12)
	if err != nil || !bytes.Equal(f[0], []byte{1}) || len(f[2]) != 4 || len(f[3]) != 4 || len(f[8]) != 8 {
		return none, ErrHolderDecisionAdmission
	}
	s := nativeHolderSuccessAssociation{
		original: bytes.Clone(f[1]), sourceShard: binary.BigEndian.Uint32(f[2]), destinationShard: binary.BigEndian.Uint32(f[3]),
		profile: bytes.Clone(f[4]), request: bytes.Clone(f[5]), certificate: bytes.Clone(f[6]),
		authority: NativeHolderOriginAuthority{SetID: bytes.Clone(f[7]), Version: binary.BigEndian.Uint64(f[8]),
			Hash: bytes.Clone(f[9]), CEBHash: bytes.Clone(f[10]), DependencyHash: bytes.Clone(f[11])},
	}
	encoded, err := c.encodeHolderSuccess(s)
	if err != nil || !bytes.Equal(raw, encoded) {
		return none, ErrHolderDecisionAdmission
	}
	return s, nil
}

// holderSuccessDecision binds structural data to the exact retained existing
// envelope, without reconstructing equivalent bytes or interpreting pending
// presence as success. The actual original/result/authority proof is separate.
func (c *holderRecordCodec) holderSuccessDecision(s nativeHolderSuccessAssociation, raw, digest []byte) (NativeHolderOriginAuthority, error) {
	var none NativeHolderOriginAuthority
	if c == nil || len(digest) != 32 || !bytes.Equal(c.native.hasher.Compute(string(raw)), digest) {
		return none, ErrHolderDecisionAdmission
	}
	f, err := c.fields(raw, 5)
	if err != nil || len(f[1]) != 8 || len(f[4]) != 32 || !bytes.HasPrefix(f[0], []byte(HolderDecisionKeyPrefix)) {
		return none, ErrHolderDecisionAdmission
	}
	keys, err := c.fields(f[0][len(HolderDecisionKeyPrefix):], 3)
	if err != nil {
		return none, err
	}
	class := HolderDecisionClass(keys[0])
	record, err := c.decisionEnvelope(class, keys[1], keys[2], raw)
	if err != nil || record.version == 0 || record.authority != s.authority.Version {
		return none, ErrHolderDecisionAdmission
	}
	view := HolderDecisionView{Class: class, Key: bytes.Clone(f[0]), Token: bytes.Clone(keys[1]), Holder: bytes.Clone(keys[2]),
		Version: record.version, CEBEpoch: record.identity.cebEpoch, Predecessor: bytes.Clone(f[2]),
		CEBHash: bytes.Clone(s.authority.CEBHash), DependencyHash: bytes.Clone(s.authority.DependencyHash)}
	request, _, err := c.writerDigest(view, f[3], record.version-1)
	if err != nil || !bytes.Equal(request, s.request) {
		return none, ErrHolderDecisionAdmission
	}
	a := s.authority
	a.Purpose = []byte(scopedCDA)
	if class == HolderFinancialCrimeDecision {
		a.Purpose = []byte(scopedFCA)
	}
	return a, nil
}

// NativeHolderSuccessRead is detached DATA from the original authenticated
// history owner, never a proof supplied by an ingress or a current raw slot.
// DecisionEnvelope is the actual retained exact decision envelope (for a
// profile, the unique founding decision); Association is the authenticated
// value at its D-addressed key under the same selected origin result/root.
type NativeHolderSuccessRead struct {
	DecisionEnvelope, Association []byte
}

// NativeHolderSuccessHistorySource refines, but never replaces, the identical
// original retention source installed in FinalityImport. The two reads must
// independently authenticate the selected native result/root, complete bounded
// ordered workset, actual original destination success and full certificate/
// authority/CEB/dependency evidence. The profile lookup uses its own O and
// commitment, including after compaction, restart and subsequent decisions.
// No raw head, current mutable index, separate success source or caller D.
type NativeHolderSuccessHistorySource interface {
	NativeHolderHistorySource
	ReadHolderSuccessAssociation(*HeaderTimeContext, []byte, NativeHolderCanonicalHead) (NativeHolderSuccessRead, error)
	ReadHolderSuccessPromotion([]byte, NativeHolderCanonicalHead, []byte, []byte) (NativeHolderSuccessRead, error)
}

// verifyHolderSuccessRead independently binds the source's authenticated
// returned data to the already authenticated exact logical head. It grants no
// proof for objects from any other source.
func (c *holderRecordCodec) verifyHolderSuccessRead(key, raw, digest, origin []byte, read NativeHolderSuccessRead, destination uint32, decoded ...*nativeHolderSuccessAssociation) (NativeHolderOriginAuthority, error) {
	var none NativeHolderOriginAuthority
	if c == nil || len(digest) != 32 || len(origin) != 32 || !bytes.Equal(c.native.hasher.Compute(string(raw)), digest) ||
		len(read.DecisionEnvelope) == 0 || len(read.DecisionEnvelope) > holderSyntheticRecordBytes {
		return none, ErrHolderDecisionAdmission
	}
	s, err := c.decodeHolderSuccess(read.Association)
	if err != nil || s.destinationShard != destination {
		return none, ErrHolderDecisionAdmission
	}
	d := c.native.hasher.Compute(string(read.DecisionEnvelope))
	authority, err := c.holderSuccessDecision(s, read.DecisionEnvelope, d)
	if err != nil {
		return none, err
	}
	f, err := c.fields(read.DecisionEnvelope, 5)
	if err != nil || !bytes.Equal(f[4], origin) {
		return none, ErrHolderDecisionAdmission
	}
	if bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) {
		if _, err = c.profileEnvelope(key, raw); err != nil || !bytes.Equal(s.profile, digest) {
			return none, ErrHolderDecisionAdmission
		}
		decisionKey, e := c.fields(f[0][len(HolderDecisionKeyPrefix):], 3)
		if e != nil {
			return none, e
		}
		profileKey, e := c.profileKey(decisionKey[2])
		if e != nil || !bytes.Equal(profileKey, key) {
			return none, ErrHolderDecisionAdmission
		}
	} else if !bytes.Equal(f[0], key) || !bytes.Equal(d, digest) || !bytes.Equal(read.DecisionEnvelope, raw) {
		return none, ErrHolderDecisionAdmission
	}
	// The optional holder-class output is assigned only after every existing
	// association, origin and exact-head check has succeeded. A nil output
	// leaves the caller's zero value, which the current reader refuses.
	if len(decoded) > 0 && decoded[0] != nil {
		*decoded[0] = s
	}
	return authority, nil
}

func sameHolderOriginAuthority(a, b NativeHolderOriginAuthority) bool {
	return bytes.Equal(a.Purpose, b.Purpose) && bytes.Equal(a.SetID, b.SetID) && a.Version == b.Version &&
		bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.CEBHash, b.CEBHash) && bytes.Equal(a.DependencyHash, b.DependencyHash)
}

// Only the actual native authority binding can admit the new semantic
// association. Component-only non-native authority owners cannot publish
// this capability; the classified production factory always binds the writer.
func (c *holderNativeClassOwner) nativeHolderSuccessSource(f *FinalityImport) (NativeHolderSuccessHistorySource, bool, error) {
	if c == nil || c.writer == nil || c.writer.admission == nil || f == nil {
		return nil, false, ErrHolderDecisionAdmission
	}
	authority, actual := c.writer.admission.inputs().authority.(*HolderNativeWriter)
	if !actual {
		return nil, false, nil
	}
	source, ok := c.inventory.(NativeHolderSuccessHistorySource)
	if authority != c.writer || !ok || check.IfNil(source) || f.args.Source != source {
		return nil, true, ErrHolderDecisionAdmission
	}
	return source, true, nil
}

// holderNativeOriginalSuccessOwner is a private continuation of the actual
// original destination owner, not a new ingress or external proof interface.
// No existing value-route owner implements it by extrapolation. It must
// authenticate the exact native original and request before any holder write,
// and the complete original terminal outcome after all accounting/output work.
type holderNativeOriginalSuccessOwner interface {
	verifyHolderOriginal(*rollbackOperation, *HolderNativeWriter, HolderDecisionRequest) (holderNativeOriginalIdentity, error)
	verifyHolderOriginalTerminal(*rollbackOperation, *HolderNativeWriter, holderNativeOriginalIdentity) error
	IsInterfaceNil() bool
}

func sameHolderOriginalSuccessOwner(a, b holderNativeOriginalSuccessOwner) bool {
	return !check.IfNil(a) && !check.IfNil(b) && reflect.TypeOf(a) == reflect.TypeOf(b) &&
		reflect.TypeOf(a).Comparable() && a == b
}

type holderNativeOriginalIdentity struct {
	hash                          []byte
	sourceShard, destinationShard uint32
}

type holderNativeSuccessDraft struct {
	writer        *HolderNativeWriter
	originalOwner holderNativeOriginalSuccessOwner
	original      holderNativeOriginalIdentity
	items         []pendingFinalCandidate
	key, value    []byte
}

func (h *nativeHolderProfileHost) prepareSuccessAssociation(original holderNativeOriginalIdentity) (*holderNativeSuccessDraft, error) {
	if h == nil || h.writer == nil || h.verifiedAuthority == nil || len(original.hash) != 32 ||
		original.destinationShard != h.writer.admission.args.Coordinator.SelfId() || len(h.items) < 1 || len(h.items) > 2 {
		return nil, ErrHolderDecisionAdmission
	}
	codec, err := newHolderRecordCodec(h.writer.admission.codec, holderSyntheticFieldBytes)
	if err != nil {
		return nil, err
	}
	s := nativeHolderSuccessAssociation{
		original: bytes.Clone(original.hash), sourceShard: original.sourceShard, destinationShard: original.destinationShard,
		request: bytes.Clone(h.verifiedAuthority.requestDigest), certificate: bytes.Clone(h.verifiedAuthority.certificateHash),
		authority: h.verifiedAuthority.clone().authority,
	}
	items := make([]pendingFinalCandidate, 0, len(h.items))
	var digest, decision []byte
	for i, item := range h.items {
		expected, e := h.records.encode(item)
		if e != nil {
			return nil, e
		}
		pending, e := h.records.key("pending", item.key)
		if e != nil {
			return nil, e
		}
		encoded, e := h.records.read(pending)
		if e != nil || !bytes.Equal(encoded, expected) {
			return nil, ErrHolderDecisionAdmission
		}
		// Commit the exact already staged native bytes, not a replacement
		// serialization of an equivalent decision.
		digest = codec.native.hasher.Compute(string(encoded))
		items = append(items, pendingFinalCandidate{key: bytes.Clone(item.key), predecessor: bytes.Clone(item.predecessor),
			body: bytes.Clone(item.body), origin: bytes.Clone(item.origin), version: item.version})
		if i == 0 && len(h.items) == 2 {
			s.profile = bytes.Clone(digest)
			continue
		}
		decision = encoded
	}
	authority, err := codec.holderSuccessDecision(s, decision, digest)
	if err != nil || !sameHolderOriginAuthority(authority, h.verifiedAuthority.authority) {
		return nil, ErrHolderDecisionAdmission
	}
	key, err := codec.holderSuccessKey(digest)
	if err != nil {
		return nil, err
	}
	value, err := codec.encodeHolderSuccess(s)
	if err != nil {
		return nil, err
	}
	original.hash = bytes.Clone(original.hash)
	return &holderNativeSuccessDraft{writer: h.writer, original: original, items: items, key: key, value: value}, nil
}

// completeHolderSuccess belongs to the original authenticated terminal
// destination callback, after its existing fee/output/result checks, still
// inside the SAME original rollbackOperation. No source-half or post-commit
// call is admitted. Until the real route owner is installed this is closed.
func (o *rollbackOperation) completeHolderSuccess(writer *HolderNativeWriter) error {
	if o == nil || o.owner == nil || writer == nil || writer.admission == nil {
		return ErrHolderDecisionAdmission
	}
	a := writer.admission
	f := a.inputs().finality
	if f == nil {
		return o.withWrite(o.owner, a.args.Accounts, func() error { return ErrHolderDecisionAdmission })
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	return o.withWrite(o.owner, a.args.Accounts, func() error {
		d := o.holderSuccessDraft
		if d == nil || d.writer != writer || !sameHolderOriginalSuccessOwner(d.originalOwner, o.holderSuccessOriginal) || o.holderSuccessWritten {
			return ErrHolderDecisionAdmission
		}
		if err := verifyReadOnlyNativeState(o.owner.stores, func() error {
			return o.holderSuccessOriginal.verifyHolderOriginalTerminal(o, writer, holderNativeOriginalIdentity{
				hash: bytes.Clone(d.original.hash), sourceShard: d.original.sourceShard, destinationShard: d.original.destinationShard})
		}, ErrHolderDecisionAdmission); err != nil {
			return err
		}
		if a.inputs().finality != f || f.records == nil || f.args.Accounts != a.args.Accounts {
			return ErrHolderDecisionAdmission
		}
		origin, _, _, err := f.executingBlock()
		if err != nil {
			return err
		}
		manifest, err := f.records.originItems(origin)
		if err != nil || len(manifest) > f.maxItems || len(d.items) < 1 || len(d.items) > 2 {
			return ErrHolderDecisionAdmission
		}
		previousIndex := -1
		for _, item := range d.items {
			if !bytes.Equal(item.origin, origin) {
				return ErrHolderDecisionAdmission
			}
			encoded, err := f.records.encode(item)
			if err != nil {
				return err
			}
			if err = f.records.check(item, encoded, false); err != nil {
				return err
			}
			digest := f.args.Hasher.Compute(string(encoded))
			index := -1
			for i, member := range manifest {
				if bytes.Equal(member, digest) {
					index = i
					break
				}
			}
			if index < 0 || (previousIndex >= 0 && index != previousIndex+1) {
				return ErrHolderDecisionAdmission
			}
			previousIndex = index
		}
		// Immutable absence and exact readback, not a mutable history index.
		before, err := f.records.read(d.key)
		if err != nil || len(before) != 0 {
			return ErrHolderDecisionAdmission
		}
		account, err := a.codec.state.systemAccount()
		if err != nil {
			return err
		}
		if err = account.SaveKeyValue(bytes.Clone(d.key), bytes.Clone(d.value)); err != nil {
			return err
		}
		if err = a.codec.state.accounts.SaveAccount(account); err != nil {
			return err
		}
		after, err := f.records.read(d.key)
		if err != nil || !bytes.Equal(after, d.value) {
			return ErrHolderDecisionAdmission
		}
		o.holderSuccessWritten = true
		return nil
	})
}

// Do not add the holder-only authenticated read work to unrelated
// finalization classes or existing isolated component fixtures.
func (h *finalityHost) requiresHolderSuccessPreflight(items []preparedFinalPromotion) bool {
	decision, ok := h.args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
	if !ok || decision == nil || decision.writer == nil || decision.writer.admission == nil {
		return false
	}
	if _, actual := decision.writer.admission.inputs().authority.(*HolderNativeWriter); !actual {
		return false
	}
	for _, item := range items {
		if bytes.HasPrefix(item.candidate.key, []byte(holderProfileKeyPrefix)) ||
			bytes.HasPrefix(item.candidate.key, []byte(HolderDecisionKeyPrefix)) {
			return true
		}
	}
	return false
}

// preflightHolderSuccess is invoked within the original import journal after
// the complete ordered workset has been locally checked, before any item is
// promoted. Only the actual native classes require this additional proof.
func (h *finalityHost) preflightHolderSuccess(items []preparedFinalPromotion) error {
	f := (*FinalityImport)(h)
	var expectedDecision, expectedAssociation []byte
	for i, item := range items {
		key := item.candidate.key
		isProfile := bytes.HasPrefix(key, []byte(holderProfileKeyPrefix))
		if !isProfile && !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) {
			continue
		}
		var class *registeredHolderClass
		if isProfile {
			registered, ok := f.args.Classes[holderProfileKeyPrefix].(*registeredHolderProfileClass)
			if !ok || registered == nil {
				return ErrHolderDecisionAdmission
			}
			class = &registered.registeredHolderClass
		} else {
			registered, ok := f.args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
			if !ok || registered == nil {
				return ErrHolderDecisionAdmission
			}
			class = &registered.registeredHolderClass
		}
		owner, ok := class.owner().(*holderNativeClassOwner)
		if !ok || owner == nil {
			return ErrHolderDecisionAdmission
		}
		source, required, err := owner.nativeHolderSuccessSource(f)
		if err != nil {
			return err
		}
		if !required {
			return ErrHolderDecisionAdmission
		}
		if len(f.canonicalRoot) != 32 || !bytes.Equal(item.candidate.origin, f.canonical) || !bytes.Equal(item.evidence, f.evidence) {
			return ErrHolderDecisionAdmission
		}
		codec, err := newHolderRecordCodec(owner.writer.admission.codec, holderSyntheticFieldBytes)
		if err != nil {
			return err
		}
		digest := f.args.Hasher.Compute(string(item.encoded))
		read, err := source.ReadHolderSuccessPromotion(bytes.Clone(key), NativeHolderCanonicalHead{
			Version: binary.BigEndian.AppendUint64(nil, item.candidate.version), Commitment: bytes.Clone(digest), Origin: bytes.Clone(item.candidate.origin),
		}, bytes.Clone(f.canonicalRoot), bytes.Clone(item.evidence))
		if err != nil {
			return err
		}
		if _, err = codec.verifyHolderSuccessRead(key, item.encoded, digest, f.canonical, read, f.args.SelfShardID); err != nil {
			return err
		}
		if isProfile {
			if len(expectedDecision) != 0 || i+1 >= len(items) || !bytes.Equal(items[i+1].encoded, read.DecisionEnvelope) {
				return ErrHolderDecisionAdmission
			}
			expectedDecision, expectedAssociation = bytes.Clone(read.DecisionEnvelope), bytes.Clone(read.Association)
		} else {
			if len(expectedDecision) != 0 {
				if !bytes.Equal(item.encoded, expectedDecision) || !bytes.Equal(read.Association, expectedAssociation) {
					return ErrHolderDecisionAdmission
				}
				expectedDecision, expectedAssociation = nil, nil
			}
			s, e := codec.decodeHolderSuccess(read.Association)
			if e != nil {
				return e
			}
			if len(s.profile) != 0 && (i == 0 || !bytes.HasPrefix(items[i-1].candidate.key, []byte(holderProfileKeyPrefix)) ||
				!bytes.Equal(f.args.Hasher.Compute(string(items[i-1].encoded)), s.profile)) {
				return ErrHolderDecisionAdmission
			}
		}
	}
	if len(expectedDecision) != 0 {
		return ErrHolderDecisionAdmission
	}
	return nil
}

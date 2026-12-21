package drwa

import (
	"bytes"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeHolderSuccessDataReader is a private factory-to-original-source
// callback for detached DATA. The original native history owner selects the
// authenticated origin root before calling it and separately verifies native
// original success, canonicality, certificates, authority and retention. It
// does not implement NativeHolderSuccessHistorySource or authorize any read.
// remaining is the existing native evidence-byte allowance left by that owner;
// used is the bytes of the physical workset keys and values read, not gas.
type NativeHolderSuccessDataReader func(root, key []byte, head NativeHolderCanonicalHead, remaining int) (read NativeHolderSuccessRead, used int, err error)

// NativeHolderRetainedAssociationDataSource reads the original association
// through the same native selected history owner. The supplied parent and
// root are comparisons with the local prior observation, not proof inputs.
// This narrower capability cannot certify original authority, promotion,
// complete head history or accepted first use.
type NativeHolderRetainedAssociationDataSource interface {
	ReadNativeRetainedHolderAssociationData(header *HeaderTimeContext, key []byte, head NativeHolderCanonicalHead, parent, root []byte) (NativeHolderSuccessRead, error)
}

// NativeHolderSuccessData binds the detached reader to the very same original
// factory-owned source and native shard importer. There is no ingress caller
// or extra state owner, and no full history capability is installed here.
func (f *FinalityImport) NativeHolderSuccessData(source FinalityEvidenceSource) NativeHolderSuccessDataReader {
	if f == nil || f.holderPrior == nil || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source || f.args.RecipientEvidenceBytes <= 0 {
		return nil
	}
	r := f.holderPrior
	return func(root, key []byte, head NativeHolderCanonicalHead, remaining int) (NativeHolderSuccessRead, int, error) {
		if remaining <= 0 || remaining > f.args.RecipientEvidenceBytes || len(root) != r.codec.hasher.Size() ||
			len(head.Origin) != r.codec.hasher.Size() || len(head.Commitment) != r.codec.hasher.Size() || len(head.Version) != 8 ||
			(!bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) && !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix))) {
			return NativeHolderSuccessRead{}, 0, ErrHolderDecisionAdmission
		}
		var out NativeHolderSuccessRead
		available := remaining
		err := r.withNativeSystemTrie(bytes.Clone(root), true, func(tracker state.DataTrieTracker) error {
			var e error
			out, e = readHolderSuccessWorkset(r.codec, tracker, f.maxItems, key, head, &available, r.shard)
			return e
		})
		if err != nil {
			return NativeHolderSuccessRead{}, remaining - available, err
		}
		return out, remaining - available, nil
	}
}

// readHolderSuccessWorkset reads every ordered, committed encoded item via the
// original pending/final manifest, work and item locators. These locators are
// cleared on promotion; only the authenticated original execution root can
// supply them for historical readback. Unrelated classes keep their existing
// bounded envelope grammar and are not interpreted by the holder reader.
func readHolderSuccessWorkset(native *registrationRecords, tracker state.DataTrieTracker, maxItems int, key []byte,
	head NativeHolderCanonicalHead, remaining *int, shard uint32) (NativeHolderSuccessRead, error) {
	var none NativeHolderSuccessRead
	records := &pendingFinalRecords{codec: native}
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	readKey := func(physical []byte) ([]byte, error) {
		if len(physical) > *remaining {
			return nil, ErrHolderDecisionAdmission
		}
		*remaining -= len(physical)
		raw, _, e := tracker.RetrieveValue(physical)
		if e != nil || len(raw) == 0 || len(raw) > native.maxBytes || len(raw) > *remaining {
			return nil, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		*remaining -= len(raw)
		return bytes.Clone(raw), nil
	}
	read := func(kind string, fields ...[]byte) ([]byte, error) {
		k, e := records.key(kind, fields...)
		if e != nil {
			return nil, e
		}
		return readKey(k)
	}
	manifest, err := read("origin", head.Origin)
	if err != nil {
		return none, err
	}
	items, err := records.decodeOriginItems(manifest)
	if err != nil || len(items) > maxItems {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	var out NativeHolderSuccessRead
	var profileKey, profile, profileDigest []byte
	profileTarget := false
	for _, digest := range items {
		logical, e := read(finalityWorkKind, head.Origin, digest)
		if e != nil {
			return none, e
		}
		item, e := read("item", head.Origin, logical)
		if e != nil || !bytes.Equal(item, digest) {
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		raw, e := read("pending", logical)
		if e != nil || records.decode(raw, logical) != nil || !bytes.Equal(native.hasher.Compute(string(raw)), digest) {
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		fields, e := native.unframe(raw, 5)
		if e != nil || !bytes.Equal(fields[4], head.Origin) {
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		target := bytes.Equal(logical, key)
		if target && (!bytes.Equal(digest, head.Commitment) || !bytes.Equal(fields[1], head.Version)) {
			return none, ErrHolderDecisionAdmission
		}
		if bytes.HasPrefix(logical, []byte(holderProfileKeyPrefix)) {
			if profile != nil {
				return none, ErrHolderDecisionAdmission
			}
			profileKey, profile, profileDigest, profileTarget = logical, raw, digest, target
			continue
		}
		if !bytes.HasPrefix(logical, []byte(HolderDecisionKeyPrefix)) {
			if profile != nil {
				return none, ErrHolderDecisionAdmission
			}
			continue
		}
		associationKey, e := codec.holderSuccessKey(digest)
		if e != nil {
			return none, e
		}
		association, e := readKey(associationKey)
		if e != nil {
			return none, e
		}
		candidate := NativeHolderSuccessRead{DecisionEnvelope: raw, Association: association}
		parsed, e := codec.decodeHolderSuccess(association)
		if e != nil || !bytes.Equal(parsed.profile, profileDigest) {
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		if _, e = codec.verifyHolderSuccessRead(logical, raw, digest, head.Origin, candidate, shard); e != nil {
			return none, e
		}
		if profile != nil {
			if _, e = codec.verifyHolderSuccessRead(profileKey, profile, profileDigest, head.Origin, candidate, shard); e != nil {
				return none, e
			}
		}
		if target || profileTarget {
			if out.DecisionEnvelope != nil {
				return none, ErrHolderDecisionAdmission
			}
			out = candidate
		}
		profileKey, profile, profileDigest, profileTarget = nil, nil, nil, false
	}
	if profile != nil || out.DecisionEnvelope == nil {
		return none, ErrHolderDecisionAdmission
	}
	return out, nil
}

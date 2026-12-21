package drwa

import (
	"bytes"
	"encoding/binary"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeHolderHistoricalRecord is detached DATA from one native committed
// system trie root. The source that selected the root still has to establish
// the complete accepted lineage and original writer/result. In particular a
// missing record here alone is never a first-use proof.
type NativeHolderHistoricalRecord struct {
	Encoded, Version, Commitment, Origin, Predecessor, Body []byte
}

// NativeHolderHistoryDataReader reads the same original native account store
// used by the importer. Its byte charge covers the physical locator/value;
// the selected native-history owner owns the separate header/result budget.
type NativeHolderHistoryDataReader func(root, key []byte, genesis bool, remaining int) (NativeHolderHistoricalRecord, int, error)

// NativeHolderOriginAuthorityReader decodes and cross-checks the original
// association DATA after its native source has authenticated the selected
// writer result and the exact historical record. It makes no appointment.
type NativeHolderOriginAuthorityReader func(key []byte, record NativeHolderHistoricalRecord, read NativeHolderSuccessRead) (NativeHolderOriginAuthority, error)

type NativeHolderCandidateEncoder func(key []byte, version uint64, predecessor, body, origin []byte) (NativeHolderHistoricalRecord, error)

// NativeHolderCurrentPromotionReader observes the actual successful F3
// promotion in the current block through the independent holder prior reader.
// It does not turn a pending or caller-supplied head into history.
type NativeHolderCurrentPromotionReader func(*HeaderTimeContext, []byte, NativeHolderCanonicalHead) error

// NativeHolderHistoryData binds a detached historical DATA read to the exact
// finality source. It allocates no independent history store or authority.
func (f *FinalityImport) NativeHolderHistoryData(source FinalityEvidenceSource) NativeHolderHistoryDataReader {
	if f == nil || f.holderPrior == nil || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source || f.args.RecipientEvidenceBytes <= 0 {
		return nil
	}
	r := f.holderPrior
	return func(root, key []byte, genesis bool, remaining int) (NativeHolderHistoricalRecord, int, error) {
		var none NativeHolderHistoricalRecord
		if len(root) != r.codec.hasher.Size() || remaining <= 0 || remaining > f.args.RecipientEvidenceBytes ||
			(!bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) && !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix))) {
			return none, 0, ErrHolderDecisionAdmission
		}
		records := &pendingFinalRecords{codec: r.codec}
		physical, err := records.key("final", key)
		if err != nil || len(physical) > remaining {
			return none, 0, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		used := len(physical)
		var out NativeHolderHistoricalRecord
		err = r.withNativeSystemTrieMode(bytes.Clone(root), true, genesis, func(tracker state.DataTrieTracker) error {
			value, _, readErr := tracker.RetrieveValue(physical)
			if readErr != nil {
				return readErr
			}
			if len(value) == 0 {
				return r.requireNativeHolderItemNonmembership(tracker, physical)
			}
			if len(value) > r.codec.maxBytes || len(value) > remaining-used || records.decode(value, key) != nil {
				return ErrHolderDecisionAdmission
			}
			fields, parseErr := r.codec.unframe(value, 5)
			if parseErr != nil || !bytes.Equal(fields[0], key) || len(fields[1]) != 8 || len(fields[4]) != r.codec.hasher.Size() ||
				(len(fields[2]) != 0 && len(fields[2]) != r.codec.hasher.Size()) {
				return keepNodeLocalFault(parseErr, ErrHolderDecisionAdmission)
			}
			used += len(value)
			out = NativeHolderHistoricalRecord{Encoded: bytes.Clone(value), Version: bytes.Clone(fields[1]),
				Commitment: bytes.Clone(r.codec.hasher.Compute(string(value))), Origin: bytes.Clone(fields[4]),
				Predecessor: bytes.Clone(fields[2]), Body: bytes.Clone(fields[3])}
			return nil
		})
		if err != nil {
			return none, used, err
		}
		return out, used, nil
	}
}

func (f *FinalityImport) NativeHolderOriginAuthorityData(source FinalityEvidenceSource) NativeHolderOriginAuthorityReader {
	if f == nil || f.holderPrior == nil || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source {
		return nil
	}
	codec, err := newHolderRecordCodec(f.holderPrior.codec, holderSyntheticFieldBytes)
	if err != nil {
		return nil
	}
	return func(key []byte, record NativeHolderHistoricalRecord, read NativeHolderSuccessRead) (NativeHolderOriginAuthority, error) {
		if len(record.Encoded) == 0 || len(record.Commitment) != codec.native.hasher.Size() || len(record.Origin) != codec.native.hasher.Size() {
			return NativeHolderOriginAuthority{}, ErrHolderDecisionAdmission
		}
		return codec.verifyHolderSuccessRead(key, record.Encoded, record.Commitment, record.Origin, read, f.args.SelfShardID)
	}
}

func (f *FinalityImport) NativeHolderCandidateData(source FinalityEvidenceSource) NativeHolderCandidateEncoder {
	if f == nil || f.holderPrior == nil || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source {
		return nil
	}
	codec := f.holderPrior.codec
	records := &pendingFinalRecords{codec: codec}
	return func(key []byte, version uint64, predecessor, body, origin []byte) (NativeHolderHistoricalRecord, error) {
		var none NativeHolderHistoricalRecord
		if version == 0 || len(origin) != codec.hasher.Size() ||
			(!bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) && !bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix))) {
			return none, ErrHolderDecisionAdmission
		}
		raw, err := records.encode(pendingFinalCandidate{key: key, version: version, predecessor: predecessor, body: body, origin: origin})
		if err != nil {
			return none, err
		}
		return NativeHolderHistoricalRecord{Encoded: raw, Version: binary.BigEndian.AppendUint64(nil, version),
			Commitment: bytes.Clone(codec.hasher.Compute(string(raw))), Origin: bytes.Clone(origin),
			Predecessor: bytes.Clone(predecessor), Body: bytes.Clone(body)}, nil
	}
}

func (f *FinalityImport) NativeHolderCurrentPromotionData(source FinalityEvidenceSource) NativeHolderCurrentPromotionReader {
	if f == nil || f.holderPrior == nil || check.IfNil(source) || reflect.TypeOf(source) != reflect.TypeOf(f.args.Source) ||
		!reflect.TypeOf(source).Comparable() || source != f.args.Source {
		return nil
	}
	r := f.holderPrior
	return func(header *HeaderTimeContext, key []byte, head NativeHolderCanonicalHead) error {
		observed, promoted, err := r.currentPromotion(header, bytes.Clone(key))
		if err != nil || !promoted || !bytes.Equal(observed.version, head.Version) ||
			!bytes.Equal(observed.commitment, head.Commitment) || !bytes.Equal(observed.origin, head.Origin) {
			return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		return nil
	}
}

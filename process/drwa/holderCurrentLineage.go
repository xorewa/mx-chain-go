package drwa

import (
	"bytes"
	"encoding/binary"
)

// verifyCurrentHolderLineage is the local continuity check of the native
// reader. It does not establish historical canonicality: the independent
// class still owes the retained canonical origin and current authority.
// An unchanged retained head is checked against the selected native parent;
// a new head must be its exact next successor and an actual successful
// observation from this original block's native finality import.
func (f *FinalityImport) verifyCurrentHolderLineage(header *HeaderTimeContext, key, raw, digest []byte) error {
	_, err := f.currentHolderLineage(header, key, raw, digest)
	return err
}

// currentHolderLineage binds C/D and the holder profile to the original
// local selected prior, authenticates the detached native FINAL record and
// only then evaluates exact in-block promotion, if applicable. Returning the
// detached binding allows a second native chain check after the independent
// class/enrollment callbacks, without accepting another root or opening a
// second journal. It does not certify an appointment or clearance by itself.
func (f *FinalityImport) currentHolderLineage(header *HeaderTimeContext, key, raw, digest []byte) (holderPriorObservation, error) {
	var none holderPriorObservation
	if f == nil || header == nil || len(raw) == 0 ||
		!bytes.Equal(f.args.Hasher.Compute(string(raw)), digest) {
		return none, ErrHolderDecisionAdmission
	}
	prior, err := f.holderPrior.readMode(header, key, true)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(prior.encoded, raw) || !bytes.Equal(prior.commitment, digest) {
		candidate, err := f.holderPrior.codec.unframe(raw, 5)
		if err != nil || !bytes.Equal(candidate[0], key) || len(candidate[1]) != 8 ||
			len(candidate[4]) != f.args.Hasher.Size() || !bytes.Equal(candidate[2], prior.commitment) {
			return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
		}
		version := binary.BigEndian.Uint64(candidate[1])
		if len(prior.encoded) == 0 {
			if version != 1 || len(candidate[2]) != 0 {
				return none, ErrHolderDecisionAdmission
			}
		} else {
			previous, e := f.holderPrior.codec.unframe(prior.encoded, 5)
			if e != nil || len(previous[1]) != 8 ||
				binary.BigEndian.Uint64(previous[1]) == ^uint64(0) ||
				binary.BigEndian.Uint64(previous[1])+1 != version {
				return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
			}
		}
		// These observations are made only after the same original importer
		// authenticates the whole execution-origin workset and applies its
		// ordered promotion. They are not external receipt logs or caller input;
		// they disappear at the end of this block, no restart fallback.
		if !f.holderPrior.matchedPromotion(header, key, candidate[1], digest, candidate[4]) {
			return none, ErrHolderDecisionAdmission
		}
	}
	// In the classified native factory, a retained head also has to
	// match the independently selected original association DATA. The
	// full class still requires independent original authority and
	// promotion/history; the data reader cannot replace any of them.
	source, available := f.args.Source.(NativeHolderRetainedAssociationDataSource)
	if available && len(prior.encoded) != 0 && bytes.HasPrefix(key, []byte(HolderDecisionKeyPrefix)) {
		// Revision 3 (R1 admission): a decision head is bound to its
		// record and association in committed current state; no history.
		if _, e := f.currentHolderDecisionSuccess(header, key, prior.encoded, prior.commitment); e != nil {
			return none, e
		}
	} else if available && len(prior.encoded) != 0 && bytes.HasPrefix(key, []byte(holderProfileKeyPrefix)) {
		// Amendment 1: a profile head is bound to its link, association and
		// founding decision record in committed current state.
		if _, e := f.currentHolderProfileSuccess(header, key, prior.encoded, prior.commitment); e != nil {
			return none, e
		}
	} else if available && len(prior.encoded) != 0 {
		previous, e := f.holderPrior.codec.unframe(prior.encoded, 5)
		if e != nil || !bytes.Equal(previous[0], key) || len(previous[1]) != 8 ||
			len(previous[4]) != f.args.Hasher.Size() {
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		head := NativeHolderCanonicalHead{Version: bytes.Clone(previous[1]),
			Commitment: bytes.Clone(prior.commitment), Origin: bytes.Clone(previous[4])}
		read, e := source.ReadNativeRetainedHolderAssociationData(header, bytes.Clone(key), head,
			bytes.Clone(prior.predecessor), bytes.Clone(prior.root))
		if e != nil {
			// R-1: the factory reader classifies each cause at its source
			// (selectedHistoryHolder): this node's store or record is
			// node-local and stops it (entry 326); the aggregate budget, a
			// link or a content refusal is the same refusal on every node.
			return none, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		codec, e := newHolderRecordCodec(f.holderPrior.codec, holderSyntheticFieldBytes)
		if e != nil {
			return none, e
		}
		if _, e = codec.verifyHolderSuccessRead(key, prior.encoded, prior.commitment, previous[4], read, f.args.SelfShardID); e != nil {
			return none, e
		}
	}
	if err = f.holderPrior.recheckNativePrior(header, prior); err != nil {
		return none, err
	}
	return prior, nil
}

package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
)

// S-1 / C-5: the qualified current-final read of a holder decision or profile
// head outside block execution, for the entry 329 soak. Read-only; it never
// stages, charges or writes. It reads committed state at the current final
// root only, through a read-only accounts view the caller opened at that
// root. Upstream precedent: the node API's final-state reads
// (state.AccountsRepository FinalStateAccountsWrapper, state/accountsDBApi.go,
// used by node.GetValueForKey / GetKeyValuePairs with OnFinalBlock), and the
// DRWA OP02 cold read (a qualification read over a copied execution parent).
// It verifies exactly what the execution-time current reads verify
// (currentHolderDecisionSuccess, currentHolderProfileSuccess): the head, its
// revision-3 record (decision) or profile link and founding decision record
// (profile), and the revision-2 association, all in that same state. A missing
// record is a refusal by rule (R1 option (i)).

// HolderQualifiedFinalHead is the verified current-final head.
type HolderQualifiedFinalHead struct {
	Key         []byte
	Envelope    []byte
	Commitment  []byte
	Version     uint64
	Origin      []byte
	Association []byte
	Profile     bool
}

// ReadQualifiedHolderFinalHead reads the FINAL head of logicalKey (a holder
// decision key, or a holder profile key) from accounts, which must be at
// finalRoot before and after the read with an empty journal.
func ReadQualifiedHolderFinalHead(accounts state.AccountsAdapter, finalRoot []byte, marshaller marshal.Marshalizer,
	hasher hashing.Hasher, maxRecordBytes int, shard uint32, logicalKey []byte) (HolderQualifiedFinalHead, error) {
	var none HolderQualifiedFinalHead
	if check.IfNil(accounts) || check.IfNil(hasher) || len(finalRoot) != hasher.Size() || len(logicalKey) == 0 {
		return none, ErrHolderDecisionAdmission
	}
	if err := requireFinalView(accounts, finalRoot); err != nil {
		return none, err
	}
	records, err := newRegistrationRecords(accounts, marshaller, hasher, maxRecordBytes)
	if err != nil {
		return none, err
	}
	codec, err := newHolderRecordCodec(records, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	heads := &pendingFinalRecords{codec: records}
	result, err := verifyQualifiedHolderFinal(heads.read, records, codec, hasher, shard, logicalKey)
	if err != nil {
		return none, err
	}
	if err = requireFinalView(accounts, finalRoot); err != nil {
		return none, err
	}
	return result, nil
}

// requireFinalView: the view is at the current final root with no journal.
func requireFinalView(accounts state.AccountsAdapter, finalRoot []byte) error {
	root, err := accounts.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	if !bytes.Equal(root, finalRoot) || accounts.JournalLen() != 0 {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// verifyQualifiedHolderFinal is the qualified current-final check over one
// committed state, read through get (a protected key of the system account
// to its value; an absent key reads empty).
func verifyQualifiedHolderFinal(get func([]byte) ([]byte, error), records *registrationRecords, codec *holderRecordCodec,
	hasher hashing.Hasher, shard uint32, logicalKey []byte) (HolderQualifiedFinalHead, error) {
	var none HolderQualifiedFinalHead
	heads := &pendingFinalRecords{codec: records}
	read := func(key []byte, e error) ([]byte, error) {
		if e != nil {
			return nil, e
		}
		return get(key)
	}
	profile := bytes.HasPrefix(logicalKey, []byte(holderProfileKeyPrefix))
	if !profile && !bytes.HasPrefix(logicalKey, []byte(HolderDecisionKeyPrefix)) {
		return none, ErrHolderDecisionAdmission
	}
	encoded, err := read(heads.key("final", logicalKey))
	if err != nil {
		return none, err
	}
	if len(encoded) == 0 {
		return none, ErrHolderDecisionAdmission // no FINAL head
	}
	commitment := hasher.Compute(string(encoded))
	head, err := codec.fields(encoded, 5)
	if err != nil || !bytes.Equal(head[0], logicalKey) || len(head[1]) != 8 || len(head[4]) != 32 {
		return none, ErrHolderDecisionAdmission
	}
	result := HolderQualifiedFinalHead{Key: bytes.Clone(logicalKey), Envelope: bytes.Clone(encoded), Commitment: commitment,
		Version: binary.BigEndian.Uint64(head[1]), Origin: bytes.Clone(head[4]), Profile: profile}
	if profile {
		rawLink, e := read(codec.holderProfileBindingKey(commitment))
		if e != nil {
			return none, e
		}
		link, e := codec.decodeHolderProfileLink(rawLink)
		if e != nil {
			return none, ErrHolderDecisionAdmission
		}
		association, e := read(codec.holderSuccessKey(link.commitment))
		if e != nil {
			return none, e
		}
		rawDecision, e := read(codec.holderBindingKey(link.commitment))
		if e != nil {
			return none, e
		}
		if _, _, e = checkHolderProfileLink(codec, shard, commitment, result.Version, result.Origin, rawLink, association, rawDecision); e != nil {
			return none, e
		}
		result.Association = association
	} else {
		rawBinding, e := read(codec.holderBindingKey(commitment))
		if e != nil {
			return none, e
		}
		association, e := read(codec.holderSuccessKey(commitment))
		if e != nil {
			return none, e
		}
		if len(rawBinding) == 0 || len(association) == 0 {
			return none, ErrHolderDecisionAdmission
		}
		b, e := codec.decodeHolderBinding(rawBinding)
		if e != nil {
			return none, e
		}
		if !bytes.Equal(b.commitment, commitment) || b.version != result.Version || !bytes.Equal(b.origin, result.Origin) ||
			b.shard != shard || !bytes.Equal(hasher.Compute(string(association)), b.associationDigest) {
			return none, ErrHolderDecisionAdmission
		}
		if _, e = codec.verifyHolderSuccessRead(logicalKey, encoded, commitment, result.Origin,
			NativeHolderSuccessRead{DecisionEnvelope: encoded, Association: association}, shard); e != nil {
			return none, e
		}
		result.Association = association
	}
	return result, nil
}

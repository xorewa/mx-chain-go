package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// registryRetentionOriginReader is a construction-only capability for the
// existing native retention owner. The native owner selects the settled
// account root; this callback reads only the registry's bounded native index.
type registryRetentionOriginReader func([]byte) (map[string]struct{}, error)

func (s *registrySettlement) retentionOriginReader() registryRetentionOriginReader {
	f := s.importer
	if check.IfNil(f.args.RecipientProofFlags) {
		return nil
	}
	codec, err := newRegistrationRecords(f.args.Accounts, f.args.Marshaller, f.args.Hasher, f.args.MaxRecordBytes)
	if err != nil {
		return nil
	}
	reader := &holderPriorReader{codec: codec, shard: f.args.SelfShardID, flags: f.args.RecipientProofFlags, trieDepth: f.args.RecipientProofTrieDepth}
	return func(root []byte) (map[string]struct{}, error) {
		origins := make(map[string]struct{})
		if len(root) != codec.hasher.Size() {
			return nil, ErrInvalidRegistryDelta
		}
		err := reader.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
			return s.readRetentionOrigins(reader, tracker, origins)
		})
		if err != nil {
			return nil, ErrInvalidRegistryDelta
		}
		return origins, nil
	}
}

// Read the same ordinal/index and exact native pending/final representation
// as registry reconstruction. Missing data is not evidence of nonmembership.
func (s *registrySettlement) readRetentionOrigins(reader *holderPriorReader, tracker state.DataTrieTracker, origins map[string]struct{}) error {
	remaining := s.importer.args.RecipientEvidenceBytes
	read := func(key []byte) ([]byte, error) {
		value, _, err := tracker.RetrieveValue(key)
		if err != nil || len(value) > remaining {
			return nil, ErrInvalidRegistryDelta
		}
		remaining -= len(value)
		if len(value) == 0 && reader.requireNativeHolderItemNonmembership(tracker, key) != nil {
			return nil, ErrInvalidRegistryDelta
		}
		return value, nil
	}
	count := func(key string) (uint64, error) {
		raw, err := read([]byte(key))
		if err != nil {
			return 0, err
		}
		if len(raw) == 0 {
			return 0, nil
		}
		if len(raw) != 8 {
			return 0, ErrInvalidRegistryDelta
		}
		return binary.BigEndian.Uint64(raw), nil
	}
	applied, err := count(localMembershipCountKey)
	if err != nil {
		return err
	}
	recorded, err := count(registryRecordedCountKey)
	if err != nil || recorded < applied || recorded > s.maxTokens {
		return ErrInvalidRegistryDelta
	}
	records := &pendingFinalRecords{codec: reader.codec}
	members := make(map[string]struct{})
	for ordinal := uint64(0); ordinal < recorded; ordinal++ {
		index, kind := registryPendingOrdinalKey(ordinal), "pending"
		if ordinal < applied {
			index, kind = localMembershipEntryKey(ordinal), "final"
		}
		token, err := read(index)
		if err != nil || !vmcommon.ValidateToken(token) {
			return ErrInvalidRegistryDelta
		}
		if _, duplicate := members[string(token)]; duplicate {
			return ErrInvalidRegistryDelta
		}
		members[string(token)] = struct{}{}
		marker, err := read(shardMemberKey(token))
		if err != nil || (ordinal < applied && !bytes.Equal(marker, []byte{1})) || (ordinal >= applied && len(marker) != 0) {
			return ErrInvalidRegistryDelta
		}
		key, err := records.key(kind, registryFinalKey(token))
		if err != nil {
			return err
		}
		raw, err := read(key)
		if err != nil || s.validateMemberRecord(records, raw, token, ordinal) != nil {
			return ErrInvalidRegistryDelta
		}
		fields, err := records.codec.unframe(raw, 5)
		if err != nil {
			return err
		}
		origins[string(fields[4])] = struct{}{}
	}
	return nil
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// registryRetentionOriginReader is a construction-only capability for the
// existing native retention owner. The native owner selects the settled
// account root; this callback reads only the registry's bounded native index.
type registryRetentionOriginReader func([]byte) (map[string]struct{}, error)

type registryRetentionReadMode struct {
	evidenceBytes  int
	maxTokens      uint64
	balanced       bool
	validateLeaves bool
}

func (s *registrySettlement) retentionOriginReader() registryRetentionOriginReader {
	f := s.importer
	if check.IfNil(f.args.RecipientProofFlags) {
		return nil
	}
	codec, err := newRegistrationRecords(f.retentionAccounts(), f.args.Marshaller, f.args.Hasher, f.args.MaxRecordBytes)
	if err != nil {
		return nil
	}
	reader := &holderPriorReader{codec: codec, shard: f.args.SelfShardID, flags: f.args.RecipientProofFlags, trieDepth: f.args.RecipientProofTrieDepth}
	// Authenticate the registry commitment through the selected account root.
	// Pre-anchor states use authenticated registry counters and the last
	// native member record as a bounded version. Reuse across account roots
	// additionally requires the native projection's unchanged generation;
	// an uncertified state-sync root must reverify the complete inventory.
	var lock sync.Mutex
	var cachedAnchor []byte
	var cachedRoot []byte
	var cachedGeneration uint64
	var cachedCertified bool
	var cachedLegacy bool
	var cachedOrigins map[string]struct{}
	var cachedMode registryRetentionReadMode
	readMode := func() registryRetentionReadMode {
		return registryRetentionReadMode{
			evidenceBytes: f.args.RecipientEvidenceBytes, maxTokens: s.maxTokens,
			balanced:       reader.flags.IsFlagEnabled(common.AutoBalanceDataTriesFlag),
			validateLeaves: reader.flags.IsFlagEnabled(common.FixDataTrieLeafValidationFlag),
		}
	}
	return func(root []byte) (map[string]struct{}, error) {
		if len(root) != codec.hasher.Size() {
			return nil, ErrInvalidRegistryDelta
		}
		lock.Lock()
		defer lock.Unlock()
		var certificate *registryRetentionCertificate
		if s.registry != nil {
			certificate = s.registry.retentionCertificate.Load()
		}
		certified := certificate != nil && bytes.Equal(certificate.root, root)
		mode := readMode()
		var anchor []byte
		var legacy bool
		var origins map[string]struct{}
		err := reader.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
			var readErr error
			anchor, legacy, readErr = readRegistryRetentionAnchor(reader, tracker)
			if readErr != nil {
				return readErr
			}
			sameVersion := cachedOrigins != nil && mode == cachedMode && cachedLegacy == legacy && bytes.Equal(cachedAnchor, anchor)
			sameRoot := bytes.Equal(cachedRoot, root)
			sameGeneration := certified && cachedCertified && cachedGeneration == certificate.generation
			if sameVersion && (sameRoot || sameGeneration) {
				origins = cachedOrigins
				return nil
			}
			origins = make(map[string]struct{})
			return s.readRetentionOrigins(reader, tracker, origins, nil)
		})
		afterMode := readMode()
		var afterCertificate *registryRetentionCertificate
		if s.registry != nil {
			afterCertificate = s.registry.retentionCertificate.Load()
		}
		// The Supernova headers executor replaces the certificate on every
		// committed block (ShardRegistry.Committed), concurrently with this
		// block-commit read. Only an observation the certificate certified
		// (the selected root was the certified root, whose generation the
		// cache reuses) depends on it; an uncertified detached read, or an
		// unchanged root and generation, is the authenticated content of the
		// selected root alone (Issue 05: such a commit stopped live nodes).
		certificateChanged := certified && !sameRetentionCertificate(certificate, afterCertificate)
		if mode != afterMode || certificateChanged {
			// The native registry owner changed while the detached read was in
			// flight. Discard the entire observation and retry at a later pin.
			// Keep a simultaneous read error for diagnosis; repeated retries
			// remain bounded by the native window's deferral clock.
			beforeGeneration, afterGeneration := uint64(0), uint64(0)
			if certificate != nil {
				beforeGeneration = certificate.generation
			}
			if afterCertificate != nil {
				afterGeneration = afterCertificate.generation
			}
			return nil, vm.DRWAWorkPending(fmt.Errorf("registry retention read changed (certificate %d to %d, mode %+v to %+v): %w",
				beforeGeneration, afterGeneration, mode, afterMode, errors.Join(ErrInvalidRegistryDelta, err)))
		}
		if err != nil {
			return nil, fmt.Errorf("registry retention root read: %w", keepNodeLocalFault(err, errors.Join(ErrInvalidRegistryDelta, err)))
		}
		if origins == nil {
			// The authenticated lookup proved the account or data trie absent.
			origins = make(map[string]struct{})
		}
		cachedAnchor, cachedLegacy = bytes.Clone(anchor), legacy
		cachedRoot, cachedCertified = bytes.Clone(root), certified
		if certificate != nil {
			cachedGeneration = certificate.generation
		} else {
			cachedGeneration = 0
		}
		cachedOrigins, cachedMode = origins, mode
		return origins, nil
	}
}

// sameRetentionCertificate reports whether two certificate observations state
// the same certified root and generation. A replaced pointer with the same
// content (an executed block that changed neither) is the same certificate.
func sameRetentionCertificate(a, b *registryRetentionCertificate) bool {
	if a == b {
		return true
	}
	return a != nil && b != nil && a.generation == b.generation && bytes.Equal(a.root, b.root)
}

// retentionLastUseReader selects only origins whose complete registry work is
// in the authenticated final ordinal prefix. A source block containing any
// pending member still has a live registry consumer and cannot be released.
// The factory calls this only after its native settled-result root is final.
func (s *registrySettlement) retentionLastUseReader() registryRetentionOriginReader {
	f := s.importer
	if check.IfNil(f.args.RecipientProofFlags) {
		return nil
	}
	codec, err := newRegistrationRecords(f.retentionAccounts(), f.args.Marshaller, f.args.Hasher, f.args.MaxRecordBytes)
	if err != nil {
		return nil
	}
	reader := &holderPriorReader{codec: codec, shard: f.args.SelfShardID,
		flags: f.args.RecipientProofFlags, trieDepth: f.args.RecipientProofTrieDepth}
	return func(root []byte) (map[string]struct{}, error) {
		if len(root) != codec.hasher.Size() {
			return nil, ErrInvalidRegistryDelta
		}
		final := make(map[string]struct{})
		all := make(map[string]struct{})
		mode := registryRetentionReadMode{evidenceBytes: f.args.RecipientEvidenceBytes,
			maxTokens: s.maxTokens, balanced: reader.flags.IsFlagEnabled(common.AutoBalanceDataTriesFlag),
			validateLeaves: reader.flags.IsFlagEnabled(common.FixDataTrieLeafValidationFlag)}
		err := reader.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
			return s.readRetentionOrigins(reader, tracker, all, final)
		})
		if mode != (registryRetentionReadMode{evidenceBytes: f.args.RecipientEvidenceBytes,
			maxTokens: s.maxTokens, balanced: reader.flags.IsFlagEnabled(common.AutoBalanceDataTriesFlag),
			validateLeaves: reader.flags.IsFlagEnabled(common.FixDataTrieLeafValidationFlag)}) {
			return nil, vm.DRWAWorkPending(errors.Join(ErrInvalidRegistryDelta, err))
		}
		if err != nil {
			return nil, keepNodeLocalFault(err, errors.Join(ErrInvalidRegistryDelta, err))
		}
		return final, nil
	}
}

func readRegistryRetentionAnchor(reader *holderPriorReader, tracker state.DataTrieTracker) ([]byte, bool, error) {
	key := []byte(registryRetentionAnchorKey)
	value, _, err := tracker.RetrieveValue(key)
	if err != nil {
		return nil, false, err
	}
	if len(value) == reader.codec.hasher.Size() {
		return value, false, nil
	}
	if len(value) != 0 {
		return nil, false, ErrInvalidRegistryDelta
	}
	if err := reader.requireNativeHolderItemNonmembership(tracker, key); err != nil {
		return nil, false, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	counts := make([]byte, 0, 16)
	for _, name := range []string{localMembershipCountKey, registryRecordedCountKey} {
		key := []byte(name)
		value, _, readErr := tracker.RetrieveValue(key)
		if readErr != nil {
			return nil, false, keepNodeLocalFault(readErr, ErrInvalidRegistryDelta)
		} else if len(value) != 0 && len(value) != 8 {
			return nil, false, ErrInvalidRegistryDelta
		}
		if len(value) == 0 {
			if err := reader.requireNativeHolderItemNonmembership(tracker, key); err != nil {
				return nil, false, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
			}
			value = make([]byte, 8)
		}
		counts = append(counts, value...)
	}
	applied, recorded := binary.BigEndian.Uint64(counts[:8]), binary.BigEndian.Uint64(counts[8:])
	if applied > recorded {
		return nil, false, ErrInvalidRegistryDelta
	}
	if recorded == 0 {
		return reader.codec.hasher.Compute(string(counts)), true, nil
	}
	index, kind := registryPendingOrdinalKey(recorded-1), "pending"
	if recorded-1 < applied {
		index, kind = localMembershipEntryKey(recorded-1), "final"
	}
	token, _, err := tracker.RetrieveValue(index)
	if err != nil {
		return nil, false, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	} else if !vmcommon.ValidateToken(token) {
		return nil, false, ErrInvalidRegistryDelta
	}
	physical, err := (&pendingFinalRecords{codec: reader.codec}).key(kind, registryFinalKey(token))
	if err != nil {
		return nil, false, ErrInvalidRegistryDelta
	}
	record, _, err := tracker.RetrieveValue(physical)
	if err != nil {
		return nil, false, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	} else if len(record) == 0 || len(record) > reader.codec.maxBytes {
		return nil, false, ErrInvalidRegistryDelta
	}
	version := make([]byte, 0, len(counts)+len(token)+len(record)+16)
	for _, field := range [][]byte{counts, token, record} {
		version = binary.BigEndian.AppendUint64(version, uint64(len(field)))
		version = append(version, field...)
	}
	return reader.codec.hasher.Compute(string(version)), true, nil
}

// Read the same ordinal/index and exact native pending/final representation
// as registry reconstruction. Missing data is not evidence of nonmembership.
func (s *registrySettlement) readRetentionOrigins(reader *holderPriorReader, tracker state.DataTrieTracker,
	origins, final map[string]struct{}) error {
	remaining := s.importer.args.RecipientEvidenceBytes
	read := func(key []byte) ([]byte, error) {
		value, _, err := tracker.RetrieveValue(key)
		if err != nil {
			return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
		} else if len(value) > remaining {
			return nil, ErrInvalidRegistryDelta
		}
		remaining -= len(value)
		if len(value) == 0 {
			if err := reader.requireNativeHolderItemNonmembership(tracker, key); err != nil {
				return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
			}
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
	if err != nil {
		return err
	}
	if recorded < applied || recorded > s.maxTokens {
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
		if err != nil {
			return err
		}
		if !vmcommon.ValidateToken(token) {
			return ErrInvalidRegistryDelta
		}
		if _, duplicate := members[string(token)]; duplicate {
			return ErrInvalidRegistryDelta
		}
		members[string(token)] = struct{}{}
		marker, err := read(shardMemberKey(token))
		if err != nil {
			return err
		}
		if (ordinal < applied && !bytes.Equal(marker, []byte{1})) || (ordinal >= applied && len(marker) != 0) {
			return ErrInvalidRegistryDelta
		}
		key, err := records.key(kind, registryFinalKey(token))
		if err != nil {
			return err
		}
		raw, err := read(key)
		if err != nil {
			return err
		}
		if err = s.validateMemberRecord(records, raw, token, ordinal); err != nil {
			return err
		}
		fields, err := records.codec.unframe(raw, 5)
		if err != nil {
			return err
		}
		origin := string(fields[4])
		origins[origin] = struct{}{}
		if final != nil {
			if ordinal < applied {
				final[origin] = struct{}{}
			} else {
				// A shared source header is live until every member it carried
				// has crossed the same irreversible final ordinal boundary.
				delete(final, origin)
			}
		}
	}
	return nil
}

// retentionAccounts is the adapter of the registry retention readers: their
// own when the factory supplied one, never the executor's live adapter then.
func (f *FinalityImport) retentionAccounts() state.AccountsAdapter {
	if !check.IfNil(f.args.RetentionAccounts) {
		return f.args.RetentionAccounts
	}
	return f.args.Accounts
}

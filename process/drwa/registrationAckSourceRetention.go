package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/multiversx/mx-chain-core-go/data/block"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// newRegistrationProofReader isolates the native account/data trie from the
// original consumer's live proof cache and state. It changes no codec.
func (s *RegistrationAckWitnessService) newRegistrationProofReader() (*ResultAccountReader, error) {
	if s == nil || s.host == nil || s.host.args.Reader == nil || s.host.args.Reader.accounts == nil {
		return nil, ErrRegistrationAckUnavailable
	}
	args := s.host.args.Reader.accounts.args
	args.StorageManager = &convergenceProofCache{nodes: make(map[string][]byte)}
	return NewResultAccountReader(args)
}

// captureRegistrationSource holds only the native source records selected by
// the exact still-open registered LEG. The authoritative source read already
// authenticated the role and finalized tuple. A native proof read against that
// root independently checks the exact protected item, but is NOT R1 finality.
// The retained nodes are the native content-addressed bytes, not a proof format.
func (s *RegistrationAckWitnessService) captureRegistrationSource(ctx context.Context, token []byte, selected selectedRegistrationAck, actual nativeRegistrationAppliedSource) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.selection == nil || s.selection.owner == nil || s.source == nil {
		return ErrRegistrationAckUnavailable
	}
	if _, ok := s.retention.(RegistrationAckSourceRetention); !ok {
		return ErrRegistrationAckUnavailable
	}
	shard := selected.target.Shard
	owner := s.selection.owner
	header, raw, err := s.ownedHeader(shard, actual.hash)
	if err != nil || header.GetNonce() != actual.nonce || len(actual.root) != owner.args.Hasher.Size() ||
		owner.reader.integrity.Verify(header) != nil || owner.args.Activation(header.GetEpoch(), header.GetRound()) != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	reader, err := s.verifyRegistrationSourceItem(selected, actual)
	if err != nil {
		return err
	}
	// Native VerifyProof authenticates a path but may ignore trailing raw
	// nodes. Re-read the exact visited paths from the verified native cache
	// before retaining anything; unrelated nodes may never enter the journal.
	actual, err = readRegistrationProofPath(reader, selected, actual, actual.root, s.host.args.EvidenceBytes)
	if err != nil {
		return err
	}
	ref, err := s.registrationAckReference(token, selected, actual.hash)
	if err != nil {
		return err
	}
	records := []RegistrationAckRecordSnapshot{{Unit: dataRetriever.BlockHeaderUnit, Shard: shard, Epoch: header.GetEpoch(), Hash: actual.hash, Record: raw}}
	records = append(records, registrationSourceNodeRecords(owner, shard, header.GetEpoch(), actual)...)
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	if err = s.requireRegistrationSourceCurrent(ctx, token, selected); err != nil {
		return err
	}
	refs, err := s.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	for _, existing := range refs {
		if bytes.Equal(existing.Consumer, ref.Consumer) {
			// One pre-R1 source per LEG. Neither a later root nor pressure on
			// the existing bounded journal may displace this reference.
			return ErrRegistrationAckUnavailable
		}
	}
	if err = s.retention.RetainRegistrationAck(&RegistrationAckRetainedSelection{reference: ref, records: records}); err != nil {
		return err
	}
	return s.requireRegistrationSourceCurrent(ctx, token, selected)
}

// registrationSourceNodeRecords records only native paths independently
// verified and trimmed to the visited account/item nodes by the caller.
func registrationSourceNodeRecords(owner *FinalityImport, shard, epoch uint32, actual nativeRegistrationAppliedSource) []RegistrationAckRecordSnapshot {
	var records []RegistrationAckRecordSnapshot
	for _, proof := range [][][]byte{actual.accountProof, actual.dataProof} {
		for _, node := range proof {
			records = append(records, RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Shard: shard, Epoch: epoch, Hash: owner.args.Hasher.Compute(string(node)), Record: node})
		}
	}
	return records
}

// verifyRegistrationSourceItem authenticates the current source role's exact
// native account item independently of R1. This supplies no finality credit.
func (s *RegistrationAckWitnessService) verifyRegistrationSourceItem(selected selectedRegistrationAck, actual nativeRegistrationAppliedSource) (*ResultAccountReader, error) {
	reader, err := s.newRegistrationProofReader()
	if err != nil {
		return nil, err
	}
	if len(actual.root) != reader.args.Hasher.Size() || !bytes.Equal(actual.value, selected.expected) {
		return nil, ErrRegistrationAckUnavailable
	}
	w := AccountItemWitness{AccountProof: actual.accountProof, DataProof: actual.dataProof}
	value, err := reader.readFrom(func(AccountItemWitness) ([]byte, interface{}, error) { return actual.root, nil, nil }, core.SystemAccountAddress, selected.key, w, s.host.args.EvidenceBytes)
	if err != nil || !bytes.Equal(value, selected.expected) {
		return nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return reader, nil
}

func (s *RegistrationAckWitnessService) requireRegistrationSourceCurrent(ctx context.Context, token []byte, selected selectedRegistrationAck) error {
	current, err := s.selection.selectRegisteredOwned(token, selected.target.EffectID, selected.target.Leg)
	if err != nil || !bytes.Equal(current.target.MetaHash, selected.target.MetaHash) ||
		!bytes.Equal(current.target.MetaRoot, selected.target.MetaRoot) || !bytes.Equal(current.expected, selected.expected) ||
		ctx.Err() != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if err = s.source.authorizeMeta(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return nil
}

// readRetainedRegistrationSource reconstructs the same native trie paths from
// the existing scoped journal. root is supplied solely by the native H result
// selected by the original R1 geometry (never by a request or raw node).
// The complete original R1 verifier must still accept the final witness.
func (s *RegistrationAckWitnessService) readRetainedRegistrationSource(selected selectedRegistrationAck, records []RegistrationAckRecordSnapshot, source nativeRegistrationAppliedSource, root []byte) (nativeRegistrationAppliedSource, error) {
	reader, err := s.newRegistrationProofReader()
	if err != nil {
		return nativeRegistrationAppliedSource{}, err
	}
	limit := s.host.args.EvidenceBytes
	remaining := limit
	rootHeld := false
	for _, record := range records {
		if record.Unit != dataRetriever.UserAccountsUnit {
			continue
		}
		if record.Shard != selected.target.Shard || len(record.Record) == 0 || len(record.Record) > remaining ||
			!bytes.Equal(reader.args.Hasher.Compute(string(record.Record)), record.Hash) {
			return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
		}
		remaining -= len(record.Record)
		rootHeld = rootHeld || bytes.Equal(record.Hash, root)
		if err = reader.args.StorageManager.Put(bytes.Clone(record.Hash), bytes.Clone(record.Record)); err != nil {
			return nativeRegistrationAppliedSource{}, err
		}
	}
	if !rootHeld {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return readRegistrationProofPath(reader, selected, source, root, limit)
}

// readRegistrationProofPath uses the existing native trie to obtain exactly
// the visited paths. It cannot generate a path absent from the retained cache.
func readRegistrationProofPath(reader *ResultAccountReader, selected selectedRegistrationAck, source nativeRegistrationAppliedSource, root []byte, limit int) (nativeRegistrationAppliedSource, error) {
	main, err := reader.proofTrie.Recreate(holders.NewDefaultRootHashesHolder(root))
	if err != nil {
		return nativeRegistrationAppliedSource{}, vm.DRWALocalRecordFault("registration ACK retained source root", ErrRegistrationAckUnavailable, err)
	}
	if check.IfNil(main) {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	accountProof, accountBytes, err := main.GetProof(core.SystemAccountAddress)
	if err != nil {
		return nativeRegistrationAppliedSource{}, vm.DRWALocalRecordFault("registration ACK retained source account", ErrRegistrationAckUnavailable, err)
	}
	if len(accountProof) == 0 || len(accountBytes) == 0 {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	account, err := reader.accountFactory.CreateAccount(core.SystemAccountAddress)
	if err != nil {
		return nativeRegistrationAppliedSource{}, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	if err = reader.args.Marshaller.Unmarshal(user, accountBytes); err != nil {
		return nativeRegistrationAppliedSource{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if !bytes.Equal(user.AddressBytes(), core.SystemAccountAddress) || len(user.GetRootHash()) == 0 {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	data, err := main.Recreate(holders.NewDefaultRootHashesHolder(user.GetRootHash()))
	if err != nil {
		return nativeRegistrationAppliedSource{}, vm.DRWALocalRecordFault("registration ACK retained source data", ErrRegistrationAckUnavailable, err)
	}
	if check.IfNil(data) {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	dataProof, err := state.RegistrationDataTrieProof(data, reader.args.Hasher, selected.key)
	if err != nil {
		return nativeRegistrationAppliedSource{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	w := AccountItemWitness{AccountProof: accountProof, DataProof: dataProof}
	value, err := reader.readFrom(func(AccountItemWitness) ([]byte, interface{}, error) { return root, nil, nil }, core.SystemAccountAddress, selected.key, w, limit)
	if err != nil || !bytes.Equal(value, selected.expected) {
		return nativeRegistrationAppliedSource{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	source.root, source.value, source.accountProof, source.dataProof = bytes.Clone(root), value, accountProof, dataProof
	return source, nil
}

// registrationOriginAlreadyHeld distinguishes the exact existing LEG outcome
// from a newer current source. It never creates a competing reference.
func (s *RegistrationAckWitnessService) registrationOriginAlreadyHeld(token []byte, selected selectedRegistrationAck, origin []byte) (bool, error) {
	refs, err := s.retention.RegistrationAckReferences()
	if err != nil {
		return false, err
	}
	for _, ref := range refs {
		if !bytes.Equal(ref.Token, token) || !bytes.Equal(ref.Effect, selected.target.EffectID) || ref.Leg != selected.target.Leg || ref.Shard != selected.target.Shard {
			continue
		}
		current, err := s.registrationAckReference(token, selected, origin)
		if err != nil || !bytes.Equal(ref.Consumer, current.Consumer) {
			return false, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
		}
		return !bytes.Equal(ref.Outcome, current.Outcome), nil
	}
	return false, nil
}

// acquireRetainedRegistrationSource uses only the exact original LEG outcome.
// It is reachable only after the live authenticated current source observed
// the same applied item. No retained record independently accepts an ACK.
func (s *RegistrationAckWitnessService) acquireRetainedRegistrationSource(token []byte, selected selectedRegistrationAck) (canonicalResultWitness, nativeRegistrationAppliedSource, error) {
	retained, ok := s.retention.(RegistrationAckSourceRetention)
	if !ok {
		return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	refs, err := retained.RegistrationAckReferences()
	if err != nil {
		return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, err
	}
	// Round 57: a candidate's node-local or pending failure is never dropped
	// into the content refusal. The worst class across candidates wins
	// (node-local over pending over refusal); once a candidate failed for
	// this node's own reason no later candidate is accepted, so this node
	// cannot select another source than a node without that fault.
	var worst error
	for _, ref := range refs {
		if !bytes.Equal(ref.Token, token) || !bytes.Equal(ref.Effect, selected.target.EffectID) || ref.Leg != selected.target.Leg || ref.Shard != selected.target.Shard {
			continue
		}
		records, readErr := retained.RegistrationAckSourceRecords(ref)
		if readErr != nil {
			return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, readErr
		}
		for _, record := range records {
			if record.Unit != dataRetriever.BlockHeaderUnit || record.Shard != ref.Shard {
				continue
			}
			candidate, refErr := s.registrationAckReference(token, selected, record.Hash)
			if refErr != nil {
				if vm.ClassOfDRWAError(refErr) == vm.DRWANodeLocal {
					return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, keepNodeLocalFault(refErr, ErrRegistrationAckUnavailable)
				}
				worst = registrationAckWorstClass(worst, refErr)
				continue
			}
			if !bytes.Equal(candidate.Consumer, ref.Consumer) || !bytes.Equal(candidate.Outcome, ref.Outcome) || worst != nil {
				continue
			}
			header, headerErr := s.host.args.Reader.header(record.Record, record.Shard)
			if headerErr != nil || !bytes.Equal(s.selection.owner.args.Hasher.Compute(string(record.Record)), record.Hash) {
				// A header record this node retains that does not decode or
				// fails its own digest is this node's record fault.
				return canonicalResultWitness{}, nativeRegistrationAppliedSource{},
					vm.DRWALocalRecordFault("retained registration ACK source header", headerErr, ErrRegistrationAckUnavailable)
			}
			actual := nativeRegistrationAppliedSource{hash: bytes.Clone(record.Hash), nonce: header.GetNonce()}
			var recovered nativeRegistrationAppliedSource
			w, acquireErr := s.acquireNativeWitnessWithSource(selected, actual, func(root []byte) (nativeRegistrationAppliedSource, error) {
				var e error
				recovered, e = s.readRetainedRegistrationSource(selected, records, actual, root)
				return recovered, e
			})
			if acquireErr == nil {
				return w, recovered, nil
			}
			if vm.ClassOfDRWAError(acquireErr) == vm.DRWANodeLocal {
				return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, keepNodeLocalFault(acquireErr, ErrRegistrationAckUnavailable)
			}
			worst = registrationAckWorstClass(worst, acquireErr)
		}
	}
	if worst != nil {
		// Pending: this node's progress has not reached the candidate.
		return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, keepNodeLocalFault(worst, ErrRegistrationAckUnavailable)
	}
	return canonicalResultWitness{}, nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
}

// registrationAckWorstClass records the first pending candidate failure. A
// node-local failure is returned at once by the caller (it is the worst
// class); a deterministic one (a candidate refused on content grounds) is
// not recorded.
func registrationAckWorstClass(worst, cause error) error {
	if worst == nil && vm.ClassOfDRWAError(cause) == vm.DRWAPending {
		return cause
	}
	return worst
}

// Both native proof decodes are attempted before the projection can be held.
// A local outage in either read must outrank pending work in the other, and
// independent outages must retain both causes for the caller.
func registrationAckProofDecodeFault(hErr, mErr error) error {
	var local, pending []error
	for _, cause := range []error{hErr, mErr} {
		switch vm.ClassOfDRWAError(cause) {
		case vm.DRWANodeLocal:
			local = append(local, cause)
		case vm.DRWAPending:
			pending = append(pending, cause)
		}
	}
	if len(local) != 0 {
		// Pending is a retry class, so its marker cannot enter this join.
		// Keep each underlying diagnostic without changing the local class.
		for _, cause := range pending {
			if original := registrationAckPendingDiagnostic(cause); original != nil {
				local = append(local, original)
			}
		}
		return vm.DRWAMarkNodeLocal(errors.Join(local...))
	}
	if len(pending) != 0 {
		return errors.Join(pending...)
	}
	return ErrRegistrationAckUnavailable
}

// DRWAWorkPending wraps the marker and the cause as separate %w operands.
// Walk only that known wrapper shape; a marker alone has no diagnostic.
func registrationAckPendingDiagnostic(err error) error {
	if err == nil || err == vm.ErrDRWANativeWorkPending {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var causes []error
		for _, child := range joined.Unwrap() {
			if diagnostic := registrationAckPendingDiagnostic(child); diagnostic != nil {
				causes = append(causes, diagnostic)
			}
		}
		return errors.Join(causes...)
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok && errors.Is(err, vm.ErrDRWANativeWorkPending) {
		return registrationAckPendingDiagnostic(wrapped.Unwrap())
	}
	if errors.Is(err, vm.ErrDRWANativeWorkPending) {
		return nil
	}
	return err
}

// captureRegistrationProjectedLinks extends one existing early source's hold
// when the actual committed native M projection and H proof first appear.
// It retains exactly one H/M pair and never provides a witness before M+2.
func (s *RegistrationAckWitnessService) captureRegistrationProjectedLinks(ctx context.Context, token []byte, selected selectedRegistrationAck, ref RegistrationAckReferenceSnapshot) error {
	retained, ok := s.retention.(RegistrationAckSourceRetention)
	if !ok || ctx == nil || ctx.Err() != nil {
		return ErrRegistrationAckUnavailable
	}
	records, err := retained.RegistrationAckSourceRecords(ref)
	if err != nil {
		return err
	}
	var sourceRecord *RegistrationAckRecordSnapshot
	var hasNodes bool
	for i := range records {
		record := &records[i]
		if record.Unit == dataRetriever.MetaBlockUnit {
			// Already holds exactly one projection, or the complete prior R1.
			return nil
		}
		if record.Unit == dataRetriever.UserAccountsUnit {
			hasNodes = true
			continue
		}
		if record.Unit != dataRetriever.BlockHeaderUnit || record.Shard != selected.target.Shard {
			continue
		}
		candidate, referenceErr := s.registrationAckReference(token, selected, record.Hash)
		if referenceErr == nil && bytes.Equal(candidate.Consumer, ref.Consumer) && bytes.Equal(candidate.Outcome, ref.Outcome) {
			if sourceRecord != nil {
				return keepNodeLocalFault(referenceErr, ErrRegistrationAckUnavailable)
			}
			sourceRecord = record
		}
	}
	if !hasNodes || sourceRecord == nil {
		return ErrRegistrationAckUnavailable
	}
	reader := s.host.args.Reader
	shard := selected.target.Shard
	executed, err := reader.header(sourceRecord.Record, shard)
	if err != nil || !bytes.Equal(s.selection.owner.args.Hasher.Compute(string(sourceRecord.Record)), sourceRecord.Hash) {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	b, _, err := s.ownedHeader(core.MetachainShardId, selected.target.MetaHash)
	if err != nil || b.GetNonce() != selected.target.MetaNonce {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	window := s.selection.owner.metaLink
	if b.GetNonce() < 2 || window.entries == 0 {
		return ErrRegistrationAckUnavailable
	}
	min := uint64(1)
	if b.GetNonce() > window.entries {
		min = b.GetNonce() - window.entries
	}
	for nonce := b.GetNonce() - 1; nonce >= min; nonce-- {
		slot, readErr := window.load(selected.account, nonce)
		if readErr != nil || len(slot) != 8+window.hashBytes || binary.BigEndian.Uint64(slot) != nonce {
			return keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
		}
		mHash := bytes.Clone(slot[8:])
		mHeader, mRaw, readErr := s.ownedHeader(core.MetachainShardId, mHash)
		if readErr != nil {
			return readErr
		}
		m, ok := mHeader.(*block.MetaBlockV3)
		if !ok || m.GetNonce() != nonce {
			return ErrRegistrationAckUnavailable
		}
		for _, proposal := range m.ShardInfoProposal {
			if proposal.ShardID != shard {
				continue
			}
			h, hRaw, readErr := s.ownedHeader(shard, proposal.HeaderHash)
			if readErr != nil {
				return readErr
			}
			if !reader.projection(m, h, executed, proposal.HeaderHash, sourceRecord.Hash) {
				continue
			}
			if _, readErr = reader.header(hRaw, shard); readErr != nil || !r1ValidProofEpoch(b, h) {
				return keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
			}
			rootMatches := false
			for _, result := range h.GetExecutionResultsHandlers() {
				if check.IfNil(result) || !bytes.Equal(result.GetHeaderHash(), sourceRecord.Hash) || result.GetHeaderNonce() != executed.GetNonce() {
					continue
				}
				actual := nativeRegistrationAppliedSource{hash: sourceRecord.Hash, nonce: executed.GetNonce()}
				_, readErr = s.readRetainedRegistrationSource(selected, records, actual, result.GetRootHash())
				if readErr == nil {
					rootMatches = true
					break
				}
				if !deterministicCause(readErr) {
					return readErr
				}
			}
			if !rootMatches {
				continue
			}
			if _, readErr = reader.header(mRaw, core.MetachainShardId); readErr != nil || !r1ValidProofEpoch(b, m) {
				return keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
			}
			mProof, readErr := s.ownedProof(core.MetachainShardId, mHash)
			if readErr != nil {
				return readErr
			}
			hProof, readErr := s.ownedProof(shard, proposal.HeaderHash)
			if readErr != nil {
				return readErr
			}
			hNative, hErr := reader.decodeProof(hProof, h, proposal.HeaderHash)
			mNative, mErr := reader.decodeProof(mProof, m, mHash)
			if hErr != nil || mErr != nil {
				return registrationAckProofDecodeFault(hErr, mErr)
			}
			if !s.host.link.sizes.IsProofSizeValid(hNative) || !s.host.link.sizes.IsProofSizeValid(mNative) {
				return ErrRegistrationAckUnavailable
			}
			if proofErr := reader.verifyR1Proof(hNative); proofErr != nil {
				return keepNodeLocalFault(proofErr, ErrRegistrationAckUnavailable)
			}
			if proofErr := reader.verifyR1Proof(mNative); proofErr != nil {
				return keepNodeLocalFault(proofErr, ErrRegistrationAckUnavailable)
			}
			// The selected finalized B owns this exact M slot. No membership
			// credit is obtained for any successor or for the original ACK.
			present, readErr := (&committedMetaLinkWindow{window: window, account: selected.account}).contains(b.GetNonce(), m.GetNonce(), mHash)
			if readErr != nil || !present {
				return keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
			}
			s.retentionMu.Lock()
			defer s.retentionMu.Unlock()
			if readErr = s.requireRegistrationSourceCurrent(ctx, token, selected); readErr != nil {
				return readErr
			}
			latest, readErr := retained.RegistrationAckSourceRecords(ref)
			if readErr != nil {
				return readErr
			}
			for _, record := range latest {
				if record.Unit == dataRetriever.MetaBlockUnit {
					return nil
				}
			}
			newRecords := []RegistrationAckRecordSnapshot{
				{Unit: dataRetriever.BlockHeaderUnit, Shard: shard, Epoch: h.GetEpoch(), Hash: proposal.HeaderHash, Record: hRaw},
				{Unit: dataRetriever.ProofsUnit, Shard: shard, Epoch: h.GetEpoch(), Hash: proposal.HeaderHash, Record: hProof},
				{Unit: dataRetriever.MetaBlockUnit, Shard: core.MetachainShardId, Epoch: m.GetEpoch(), Hash: mHash, Record: mRaw},
				{Unit: dataRetriever.ProofsUnit, Shard: core.MetachainShardId, Epoch: m.GetEpoch(), Hash: mHash, Record: mProof},
			}
			if readErr = retained.RetainRegistrationAck(&RegistrationAckRetainedSelection{reference: ref, records: newRecords}); readErr != nil {
				return readErr
			}
			return s.requireRegistrationSourceCurrent(ctx, token, selected)
		}
		if nonce == min {
			break
		}
	}
	return ErrRegistrationAckUnavailable
}

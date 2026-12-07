package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
)

// RegistrationAckShardTerminalObserver is the owning shard's private local
// terminal observation lifecycle. It never starts a listener, submits an
// operation or runs network I/O on the native execution goroutine.
type RegistrationAckShardTerminalObserver struct {
	owner  *registrationAckShardApplication
	wake   chan struct{}
	done   chan struct{}
	stop   context.CancelFunc
	mu     sync.Mutex
	active context.CancelFunc
	once   sync.Once
}

// StartNativeApplicationTerminalObserver starts only the original classified
// source owner's local lifecycle, already bound to the sealed role and journal.
func (s *RegistrationAckShardSelection) StartNativeApplicationTerminalObserver() (*RegistrationAckShardTerminalObserver, error) {
	if s == nil || s.owner == nil || s.owner.registrationApplication == nil {
		return nil, nil
	}
	c := s.owner.registrationApplication
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.local == nil || check.IfNil(c.final) || c.terminal != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	ctx, cancel := context.WithCancel(context.Background())
	worker := &RegistrationAckShardTerminalObserver{owner: c, wake: make(chan struct{}, 1), done: make(chan struct{}), stop: cancel}
	c.terminal = worker
	go worker.run(ctx)
	worker.notify() // cold restart: observe only already-retained actual state
	return worker, nil
}

func (w *RegistrationAckShardTerminalObserver) notify() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active != nil {
		w.active()
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *RegistrationAckShardTerminalObserver) run(ctx context.Context) {
	defer close(w.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			w.mu.Lock()
			work, cancel := context.WithCancel(ctx)
			w.active = cancel
			w.mu.Unlock()
			// Recover an already durably held application only from the
			// actual current own-shard finalized tuple. An unavailable
			// pending reference cannot block other terminal observations.
			_ = w.owner.reconcileCurrentApplicationSettlement(work)
			_ = w.owner.reconcileTerminal(work)
			cancel()
			w.mu.Lock()
			w.active = nil
			w.mu.Unlock()
		}
	}
}

// Close cancels only the local observer; it changes no journal reference.
func (w *RegistrationAckShardTerminalObserver) Close() error {
	if w != nil {
		w.once.Do(func() {
			w.stop()
			<-w.done
		})
	}
	return nil
}

func (c *registrationAckShardApplication) reconcileTerminal(ctx context.Context) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.local == nil || c.authorize == nil || c.authorize() != nil {
		return ErrRegistrationAckUnavailable
	}
	refs, err := c.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	var firstErr error
	for _, ref := range refs {
		if ctx.Err() != nil {
			return ErrRegistrationAckUnavailable
		}
		if err = c.reconcileTerminalReference(ctx, ref); err != nil {
			// Later finalized own-shard context may permit the exact same
			// read. An unavailable reference cannot release any other one.
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (c *registrationAckShardApplication) reconcileTerminalReference(ctx context.Context, ref RegistrationAckReferenceSnapshot) error {
	if c == nil || c.owner == nil || ctx == nil || ctx.Err() != nil || c.local == nil || c.authorize == nil || c.authorize() != nil {
		return ErrRegistrationAckUnavailable
	}
	shard := c.owner.SelfShardID()
	size := c.owner.args.Hasher.Size()
	if ref.Shard != shard || ref.Leg != shard || len(ref.Consumer) != size || len(ref.Effect) != size || len(ref.Outcome) != size {
		return ErrRegistrationAckUnavailable
	}
	carrier, _, err := c.destination.appliedLegKey(ref.Effect)
	if err != nil {
		return err
	}
	consumer, err := carrier.digest("LEG", ref.Effect, binary.BigEndian.AppendUint32(nil, shard))
	if err != nil || !bytes.Equal(consumer, ref.Consumer) {
		return ErrRegistrationAckUnavailable
	}
	if _, err = c.readSettledApplication(ref); err != nil {
		return err
	}
	before, native, err := registrationAckCommittedRecords(c.owner, c.final, size)
	if err != nil {
		return err
	}
	actual, err := c.local.readHeldTerminal(ctx, shard, ref, c.owner.args.RecipientEvidenceBytes)
	if err != nil {
		return err
	}
	if err = c.verifyCurrentTerminal(before, native[0].Record, ref, actual); err != nil {
		return err
	}
	afterRemote, err := c.local.readHeldTerminal(ctx, shard, ref, c.owner.args.RecipientEvidenceBytes)
	if err != nil || !bytes.Equal(afterRemote.hash, actual.hash) || !bytes.Equal(afterRemote.root, actual.root) ||
		afterRemote.nonce != actual.nonce || !bytes.Equal(afterRemote.value, actual.value) {
		return ErrRegistrationAckUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	after, err := registrationAckSnapshot(c.final, size)
	if err != nil || !before.Equal(after) || ctx.Err() != nil || c.authorize() != nil {
		return ErrRegistrationAckUnavailable
	}
	current, err := c.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	matches := 0
	for _, candidate := range current {
		if bytes.Equal(candidate.Consumer, ref.Consumer) {
			if !bytes.Equal(candidate.Outcome, ref.Outcome) || !bytes.Equal(candidate.Effect, ref.Effect) ||
				!bytes.Equal(candidate.Token, ref.Token) || candidate.Leg != ref.Leg || candidate.Shard != ref.Shard {
				return ErrRegistrationAckUnavailable
			}
			matches++
		}
	}
	if matches != 1 {
		return ErrRegistrationAckUnavailable
	}
	return c.retention.ReleaseRegistrationAck(&RegistrationAckCompletedReference{consumer: bytes.Clone(ref.Consumer), outcome: bytes.Clone(ref.Outcome)})
}

// readSettledApplication reads the original owning-shard journal, not the
// current account root. Its existing native settlement record and retained
// first-root paths must agree. This is local acquisition, never R1 admission.
func (c *registrationAckShardApplication) readSettledApplication(ref RegistrationAckReferenceSnapshot) (data.ExecutionResultHandler, error) {
	shard := c.owner.SelfShardID()
	// A prior source hold without a settled execution record cannot be
	// terminally released by this observer.
	records, err := c.retention.RegistrationAckSourceRecords(ref)
	if err != nil {
		return nil, err
	}
	var settled data.ExecutionResultHandler
	for _, record := range records {
		if record.Unit != dataRetriever.ExecutionResultsUnit {
			continue
		}
		if settled != nil || record.Shard != shard {
			return nil, ErrRegistrationAckUnavailable
		}
		settled, err = process.UnmarshalShardExecutionResult(c.owner.args.Marshaller, record.Record)
		if err != nil || check.IfNil(settled) || !bytes.Equal(settled.GetHeaderHash(), record.Hash) || settled.GetHeaderEpoch() != record.Epoch {
			return nil, ErrRegistrationAckUnavailable
		}
	}
	if check.IfNil(settled) || c.verifyApplicationRoot(ref, settled, records) != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	return settled, nil
}

func (c *registrationAckShardApplication) verifyCurrentTerminal(before common.BlockInfo, bRaw []byte, ref RegistrationAckReferenceSnapshot, actual nativeRegistrationAppliedSource) error {
	f := c.owner
	shard := f.SelfShardID()
	limit := f.args.RecipientEvidenceBytes
	size := f.args.Hasher.Size()
	if check.IfNil(before) || len(actual.hash) != size || len(actual.root) != size ||
		len(actual.value) == 0 || actual.nonce == 0 {
		return ErrRegistrationAckUnavailable
	}
	b, err := process.UnmarshalShardHeaderV3(f.args.Marshaller, bRaw)
	if err != nil || b.GetShardID() != shard || b.GetNonce() != before.GetNonce() ||
		!bytes.Equal(f.args.Hasher.Compute(string(bRaw)), before.GetHash()) {
		return ErrRegistrationAckUnavailable
	}
	refs := b.GetMetaBlockHashes()
	if len(refs) == 0 || len(refs) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return ErrRegistrationAckUnavailable
	}
	s, err := f.fetch(core.MetachainShardId, actual.hash)
	if err != nil || !s.header.IsHeaderV3() || s.header.GetNonce() != actual.nonce {
		return ErrRegistrationAckUnavailable
	}
	flags := &recipientSourceEpochFlags{EnableEpochsHandler: f.args.RecipientProofFlags, epoch: s.header.GetEpoch()}
	accounts, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)}, Marshaller: f.args.Marshaller, Hasher: f.args.Hasher,
		EnableEpochsHandler: flags, MaxTrieLevelInMemory: f.args.RecipientProofTrieDepth})
	if err != nil {
		return err
	}
	reader := *f.reader
	reader.accounts = accounts
	w := canonicalResultWitness{Consumer: bRaw, Account: AccountItemWitness{ExecutedHeader: s.raw, AccountProof: actual.accountProof, DataProof: actual.dataProof}}
	remaining := limit
	charge := func(raw []byte) bool {
		if len(raw) == 0 || len(raw) > remaining {
			return false
		}
		remaining -= len(raw)
		return true
	}
	if !charge(bRaw) || !charge(s.raw) {
		return ErrRegistrationAckUnavailable
	}
	for _, list := range [][][]byte{actual.accountProof, actual.dataProof} {
		for _, raw := range list {
			if !charge(raw) {
				return ErrRegistrationAckUnavailable
			}
		}
	}
	anchor := refs[len(refs)-1]
	for count := 0; count < f.maxItems && len(anchor) == size; count++ {
		h, readErr := f.fetchProofed(core.MetachainShardId, anchor)
		if readErr != nil || !h.header.IsHeaderV3() || !charge(h.raw) || !charge(h.proof) {
			return ErrRegistrationAckUnavailable
		}
		w.MetaHeaders, w.MetaProofs = append(w.MetaHeaders, h.raw), append(w.MetaProofs, h.proof)
		for _, result := range h.header.GetExecutionResultsHandlers() {
			if check.IfNil(result) || !bytes.Equal(result.GetHeaderHash(), actual.hash) || result.GetHeaderNonce() != actual.nonce ||
				!bytes.Equal(result.GetRootHash(), actual.root) {
				continue
			}
			w.Account.Header = h.raw
			value, err := reader.read(before.GetHash(), shard, core.MetachainShardId, actual.hash,
				adminHistoryEntryKey(ref.Effect), w, limit)
			if err != nil || !bytes.Equal(value, actual.value) {
				return ErrRegistrationAckUnavailable
			}
			fields, err := decodeAdminHistoryEntry(c.destination.codec, value, ref.Token, ref.Effect)
			if err != nil || ref.Leg >= uint32(len(fields[4])/4) || binary.BigEndian.Uint32(fields[4][4*ref.Leg:]) != shard {
				return ErrRegistrationAckUnavailable
			}
			slot := fields[5][int(ref.Leg)*size : (int(ref.Leg)+1)*size]
			if !bytes.Equal(slot, ref.Outcome) || bytes.Equal(slot, make([]byte, size)) {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}
		if h.header.GetNonce() <= actual.nonce || bytes.Equal(h.header.GetPrevHash(), anchor) {
			break
		}
		anchor = h.header.GetPrevHash()
	}
	return ErrRegistrationAckUnavailable
}

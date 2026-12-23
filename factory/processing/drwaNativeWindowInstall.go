package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb"
)

const nativeWindowDirectory = "DRWANativeCertificateHistory"

var (
	nativeWindowCutoverKey     = []byte("DRWA/finality-evidence-native-window-cutover/1")
	nativeWindowIncompleteMark = []byte{0}
)

var errNativeWindowContinuity = vm.DRWALocalRecordFault("errNativeWindowContinuity", fmt.Errorf("native history continuity is unproved: %w", drwa.ErrFinalityImport))
var errNativeWindowSelectionMissing = vm.DRWAConfigFault("errNativeWindowSelectionMissing", fmt.Errorf("DRWA native-history allocation missing for classified role: %w", drwa.ErrFinalityImport))

func requireDRWANativeHistorySelection(startup *config.DRWAInitialProgrammeStartup, selected config.DRWANativeHistoryLimits, classified bool) error {
	if startup == nil {
		return drwa.ErrFinalityImport
	}
	// Detached factory fixtures have no authenticated startup record. Real
	// original and persisted CLI roles carry its digest before any storage is
	// opened; their 8 KiB legacy journal needs the separate allocation even
	// before Supernova activates. A wider AggregateBytes keeps the legacy
	// journal layout; it is not enforced to be a fixture, and that layout
	// stops on the first native record above its frame (EXT-6 site 4, OPEN:
	// no sealed package selects it; Round 56 branch claude/ext6-site4-20261218).
	if !classified || startup.OriginalDatabasePath == "" || startup.RecordDigest == ([32]byte{}) ||
		startup.Limits.AggregateBytes > 8192 {
		return nil
	}
	if selected.Bytes <= 0 || selected.Entries <= 0 {
		return errNativeWindowSelectionMissing
	}
	return nil
}

// Own the separate history lifetime under the existing local retention
// construction. Its storage is inaccessible through ordinary storer methods.
type nativeWindowOwnedRetention struct {
	storage.Storer
	history *nativeWindowStore
}

func (s *nativeWindowOwnedRetention) Close() error {
	return errors.Join(s.history.Close(), s.Storer.Close())
}

func (s *nativeWindowOwnedRetention) DestroyUnit() error {
	if err := s.history.Close(); err != nil {
		return err
	}
	return s.Storer.DestroyUnit()
}

// The startup record selects capacity independently of ACK framing. An old
// journal lists surviving references, so it cannot certify the complete window.
func (e *drwaFinalityEvidence) installNativeWindow(startup *config.DRWAInitialProgrammeStartup, maxOpenFiles int) error {
	p := e.retention
	p.mut.Lock()
	defer p.mut.Unlock()
	// Both owners compare native proofs by the header they certify.
	p.marshaller = e.marshaller
	mark, err := p.store.Get(nativeWindowCutoverKey)
	if err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
		return err
	}
	marked := err == nil
	selected := e.nativeHistorySelection
	if selected == (config.DRWANativeHistoryLimits{}) {
		if marked {
			return drwa.ErrFinalityImport
		}
		// Every classified DRWA role needs the complete certificate window.
		// The original metachain witness additionally retains the current ACK
		// anchor independently of LEG references. The legacy 8 KiB journal
		// cannot hold both after V3 activation. Refuse an unselected original
		// or persisted role before it can run with incomplete native history.
		if startup.OriginalDatabasePath != "" && startup.RecordDigest != ([32]byte{}) && e.windowValidity > 0 && p.maxBytes <= 8192 {
			return errNativeWindowSelectionMissing
		}
		return nil
	}
	if p.failure != nil {
		return p.failure
	}
	if e.windowValidity == 0 || p.maxBytes != 8192 || selected.Bytes <= 0 || selected.Entries <= 0 {
		return drwa.ErrFinalityImport
	}
	// The old capacity mark lacked a continuity proof. The ACK owner can
	// revoke a new mark if a capture fault cannot reach the history store.
	if marked && (len(mark) == 16 || bytes.Equal(mark, nativeWindowIncompleteMark)) {
		return errNativeWindowContinuity
	}
	capacity := binary.BigEndian.AppendUint64([]byte{2}, uint64(selected.Bytes))
	capacity = binary.BigEndian.AppendUint64(capacity, uint64(selected.Entries))
	if marked && !bytes.Equal(mark, capacity) {
		return drwa.ErrFinalityImport
	}
	path := filepath.Join(startup.OriginalDatabasePath, nativeWindowDirectory)
	_, err = os.Lstat(path)
	missing := os.IsNotExist(err)
	if err != nil && !missing {
		return err
	}
	if (marked && missing) || (!startup.Persisted && (marked || !missing)) {
		return drwa.ErrFinalityImport
	}
	if !marked {
		// Check the exact bytes for the old corruption errors, but never use
		// individually valid pins as a completeness witness.
		if err = e.verifyLegacyWindowPins(); err != nil {
			return err
		}
		if missing && startup.Persisted {
			return errNativeWindowContinuity
		}
	}

	limits := nativeWindowLimits{bytes: selected.Bytes, entries: selected.Entries}
	// EXT-6: registration ACK holds have their own partition. Without a
	// selected ACK bound they keep the journal frame's existing bound.
	ackLimits := nativeWindowLimits{bytes: selected.AckBytes, entries: selected.AckEntries}
	if selected.AckBytes == 0 && selected.AckEntries == 0 {
		ackLimits = nativeWindowLimits{bytes: p.maxBytes, entries: p.maxEntries}
	}
	// Inspect an uncommitted existing store read-only for cross-store conflicts.
	history, err := openNativeHistory(path, e.hasher.Size(), limits, ackLimits, maxOpenFiles, missing, !marked && !missing, e.validateNativeWindowOrigin)
	if err != nil {
		return err
	}
	history.marshaller = e.marshaller
	frame := p.entries
	if marked || missing {
		// EXT-6: the journal's pins live in the separate history. Load and
		// verify them; move pins still in the frame (earlier layout) in one
		// batch. A frame that disagrees with stored pins is not continuous.
		native, loadErr := p.loadNativeJournal(history, e.verifyStoredJournalRecord)
		if loadErr == nil && len(frame) != 0 {
			loadErr = p.adoptFramePins(history, frame, native)
			native = frame
		}
		if loadErr != nil {
			return errors.Join(loadErr, history.Close())
		}
		p.entries = native
	}
	if err = p.commitNativeWindow(history, marked, missing, capacity); err != nil {
		p.entries = frame
		return errors.Join(err, history.Close())
	}
	if len(frame) != 0 {
		// The pins are durable in the history; the frame no longer holds them.
		if err = p.store.Put([]byte(finalityRetentionKey), []byte("[]")); err != nil {
			p.failure = err
			return err
		}
	}
	e.windowStore = history
	e.windowFrontier = history.frontier
	e.setNativeHistoryStatus(nativeHistoryStatusOK)
	e.storage.AddStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit, &nativeWindowOwnedRetention{Storer: p.store, history: history})
	return nil
}

// Verify the persisted pruning coordinate against its exact original header
// before the recovered index can release or serve a record.
func (e *drwaFinalityEvidence) validateNativeWindowOrigin(origin nativeWindowOrigin, hash, raw []byte) error {
	header, err := process.UnmarshalHeader(origin.shard, e.marshaller, raw)
	if err != nil || check.IfNil(header) || header.GetEpoch() != origin.epoch || header.GetShardID() != origin.shard {
		return drwa.ErrFinalityImport
	}
	verified, ms, err := e.windowHeader(header, hash)
	if err != nil || uint64(ms) != origin.time || !bytes.Equal(verified, raw) {
		return drwa.ErrFinalityImport
	}
	return nil
}

// verifyLegacyWindowPins runs under the ACK lock. Each retained object must
// match its original coordinates even though its window cannot be imported.
func (e *drwaFinalityEvidence) verifyLegacyWindowPins() error {
	p := e.retention
	headers := make(map[string]data.HeaderHandler)
	for _, pin := range p.entries {
		if (pin.Unit != dataRetriever.MetaBlockUnit && pin.Unit != dataRetriever.BlockHeaderUnit) ||
			!finalityContainsConsumer(pin.Consumers, e.windowConsumer(pin.Hash)) {
			continue
		}
		shard := uint32(0)
		if pin.Unit == dataRetriever.MetaBlockUnit {
			shard = core.MetachainShardId
		}
		header, err := process.UnmarshalHeader(shard, e.marshaller, pin.Record)
		if err != nil {
			return vm.DRWALocalRecordFault("verifyLegacyWindowPins", err)
		}
		if check.IfNil(header) {
			return vm.DRWALocalRecordFault("verifyLegacyWindowPins")
		}
		if _, _, err := e.windowHeader(header, pin.Hash); err != nil {
			return vm.DRWAMarkNodeLocal(err)
		}
		if windowHeaderUnit(header.GetShardID()) != pin.Unit {
			return vm.DRWALocalRecordFault("verifyLegacyWindowPins")
		}
		if header.GetEpoch() != pin.Epoch {
			return drwa.ErrFinalityImport
		}
		headers[string(pin.Hash)] = header
	}
	for _, pin := range p.entries {
		if !finalityContainsConsumer(pin.Consumers, e.windowConsumer(pin.Hash)) {
			continue
		}
		header, ok := headers[string(pin.Hash)]
		if !ok || pin.Epoch != header.GetEpoch() {
			return drwa.ErrFinalityImport
		}
		if err := e.verifyWindowRecord(pin.Unit, header, pin.Hash, pin.Record); err != nil {
			return err
		}
	}
	if len(headers) != 0 {
		return errNativeWindowContinuity
	}
	return nil
}

// Both owners share one native record identity, including when the record is
// also held by ACK, LEG or registry. Under the ACK lock, validate before any
// commit. History prepares the witness first. The ACK mark is the commit point,
// and no fallible installation step or ACK journal rewrite follows it.
func (p *drwaFinalityEvidenceRetention) commitNativeWindow(history *nativeWindowStore, marked, fresh bool, capacity []byte) error {
	for _, entry := range p.entries {
		if err := history.matches(entry); err != nil {
			return err
		}
	}
	if marked {
		witness, err := history.db.Get(nativeWindowContinuityKey, nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			return vm.DRWALocalRecordFault("native window continuity witness", errNativeWindowContinuity, err)
		}
		if err == nil && !bytes.Equal(witness, capacity) {
			return errNativeWindowContinuity
		}
		if err != nil {
			return err
		}
	} else if !fresh {
		return errNativeWindowContinuity
	} else {
		if err := history.putContinuity(capacity); err != nil {
			return err
		}
		if err := p.store.Put(nativeWindowCutoverKey, capacity); err != nil {
			return err
		}
	}
	p.window = history
	return nil
}

func (p *drwaFinalityEvidenceRetention) retainSeparateWindow(hash []byte, origin nativeWindowOrigin, header []byte, unit dataRetriever.UnitType, raw []byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	for _, item := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{windowHeaderUnit(origin.shard), header}, {unit, raw}} {
		at, found := p.position(item.unit, hash)
		if found && (p.entries[at].Epoch != origin.epoch || !sameNativeRecord(p.marshaller, item.unit, p.entries[at].Record, item.raw)) {
			return drwa.ErrFinalityImport
		}
	}
	return p.window.retain(hash, origin, header, unit, raw)
}

// adoptFramePins moves the frame's pins into an empty journal of the history,
// or accepts an identical set left by an interrupted earlier move.
func (p *drwaFinalityEvidenceRetention) adoptFramePins(history *nativeWindowStore, frame, native []finalityEvidencePin) error {
	if len(native) != 0 {
		want, err := json.Marshal(frame)
		if err != nil {
			return err
		}
		got, err := json.Marshal(native)
		if err != nil || !bytes.Equal(want, got) {
			return errNativeWindowContinuity
		}
		return nil
	}
	parts, err := nativeJournalParts(frame)
	if err != nil {
		return err
	}
	puts := make([]nativeJournalWrite, 0, len(parts))
	for key, part := range parts {
		puts = append(puts, nativeJournalWrite{key: []byte(key), value: part.value()})
	}
	return history.writeJournal(puts, nil)
}

// verifyStoredJournalRecord binds stored bytes to the pin's identity: the
// content hash of a header or trie node, or the certified header hash of a
// proof or execution result.
func (e *drwaFinalityEvidence) verifyStoredJournalRecord(pin finalityEvidencePin, raw []byte) error {
	if check.IfNil(e.hasher) || check.IfNil(e.marshaller) {
		return drwa.ErrFinalityImport
	}
	switch pin.Unit {
	case dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit, dataRetriever.UserAccountsUnit:
		if bytes.Equal(e.hasher.Compute(string(raw)), pin.Hash) {
			return nil
		}
	case dataRetriever.ProofsUnit:
		proof := &block.HeaderProof{}
		err := e.marshaller.Unmarshal(proof, raw)
		if err != nil {
			return vm.DRWALocalRecordFault("stored journal proof", errNativeWindowContinuity, err)
		}
		if bytes.Equal(proof.HeaderHash, pin.Hash) {
			return nil
		}
	case dataRetriever.ExecutionResultsUnit:
		result, metaErr := process.UnmarshallMetaExecutionResult(e.marshaller, raw)
		if metaErr == nil && !check.IfNil(result) &&
			bytes.Equal(result.GetHeaderHash(), pin.Hash) {
			return nil
		}
		shardResult, shardErr := process.UnmarshalShardExecutionResult(e.marshaller, raw)
		if shardErr == nil && !check.IfNil(shardResult) &&
			bytes.Equal(shardResult.GetHeaderHash(), pin.Hash) {
			return nil
		}
		if metaErr != nil || shardErr != nil {
			return vm.DRWALocalRecordFault("stored journal execution result", errNativeWindowContinuity, metaErr, shardErr)
		}
	}
	return errNativeWindowContinuity
}

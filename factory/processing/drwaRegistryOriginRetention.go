package processing

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb"
)

// BindRegistryOriginRetention is called only when the shard's native
// registry class is constructed. It supplies a bounded registry-only read,
// not a general history interface or a source of finality.
func (e *drwaFinalityEvidence) BindRegistryOriginRetention(read func([]byte) (map[string]struct{}, error)) error {
	if e.retention == nil || e.windowValidity == 0 {
		return nil
	}
	if read == nil || e.registryOrigins != nil || e.persistedRegistryOrigins != nil {
		return vm.DRWAConfigFault("BindRegistryOriginRetention")
	}
	if e.persistedRegistryShard != nil {
		// Keep the construction-only reader behind the live readiness gate.
		// Native storage sync installs the settled head after component creation.
		e.persistedRegistryOrigins = read
		return nil
	}
	if e.history == nil || e.history.registrationSettledHead == nil {
		return vm.DRWAConfigFault("BindRegistryOriginRetention")
	}
	e.registryOrigins = read
	return nil
}

// BindRegistryLastUse receives only the registry class's authenticated final
// ordinal reader. This is a separate capability from the all-origin window
// reader: an origin still pending must retain its own native records.
func (e *drwaFinalityEvidence) BindRegistryLastUse(read func([]byte) (map[string]struct{}, error)) error {
	if e.retention == nil || e.windowValidity == 0 {
		return nil
	}
	if read == nil || e.registryLastUse != nil || (e.registryOrigins == nil && e.persistedRegistryOrigins == nil) {
		return drwa.ErrFinalityImport
	}
	e.registryLastUse = read
	return nil
}

// The execution-results storage owner supplies both durable reads and the
// revision that fences reuse across epoch rotation and native deletions.
type persistedRegistryWriter interface {
	VerifyPersistedWriterBatch(epoch uint32, expected map[string][]byte) error
	EpochStorageRevision() (revision uint64, allowRetiredEpochs bool)
}

type persistedRegistryWriterView struct {
	writer             persistedRegistryWriter
	revision           uint64
	allowRetiredEpochs bool
}

func (e *drwaFinalityEvidence) persistedRegistryWriterView() (persistedRegistryWriterView, error) {
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		// This node's execution-result writer unit is its configuration.
		return persistedRegistryWriterView{}, vm.DRWAConfigFault("persisted registry writer unit", drwa.ErrFinalityImport, err)
	}
	writer, ok := storer.(persistedRegistryWriter)
	if !ok || check.IfNil(storer) {
		// A results unit without the writer capability is this node's
		// storage wiring, not committed content and not absent history.
		return persistedRegistryWriterView{}, vm.DRWAConfigFault("persisted registry writer capability", drwa.ErrFinalityImport)
	}
	revision, allowRetiredEpochs := writer.EpochStorageRevision()
	return persistedRegistryWriterView{writer: writer, revision: revision, allowRetiredEpochs: allowRetiredEpochs}, nil
}

type persistedRegistrySnapshot struct {
	headNonce   uint64
	revision    uint64
	writers     persistedRegistryWriterView
	headHash    []byte
	identity    *drwa.DeploymentIdentity
	genesis     []byte
	genesisHash []byte
	resultNonce uint64
	resultHash  []byte
	resultRoot  []byte
	origins     map[string]struct{}
}

// errSettledSelectionAdvanced reports that the native settled selection moved
// forward past the header the caller read. The fork detector settles headers
// from other goroutines, so a settled pair read before the owner's lock can be
// overtaken before or during the registry read. The registry result is not
// used and nothing is pruned, archived or released: the window advance is
// deferred to a later pin, which carries the then-current settled head. The
// owner never rebinds to the newer head itself. The snapshot still refuses
// with its path's error (vm.ErrDRWAExecution or drwa.ErrFinalityImport);
// only the window advance reads this cause as a deferral.
var errSettledSelectionAdvanced = errors.New("DRWA native settled selection advanced past the given header")

// deferSettledAdvance defers a window advance whose settled header was
// overtaken. Deferral is bounded by the window's own clock: once deferrals
// have continued while the given settled frontier moved on by more than one
// certificate validity (MaxCertificateValidityMilliseconds), expired history
// would be held for over twice its validity, and the deferral becomes a
// native-window fault. A hold of unknown registry origins is not a deferral:
// the selection was not ahead of the given header, so it ends the episode,
// and the held window is bounded by its history capacity instead. Called with
// windowMu held.
func (e *drwaFinalityEvidence) deferSettledAdvance(frontier uint64) error {
	if e.settledDeferredSince == 0 || frontier < e.settledDeferredSince {
		e.settledDeferredSince = frontier
		return nil
	}
	if frontier-e.settledDeferredSince > e.windowValidity {
		return vm.DRWAContextChanged(fmt.Errorf("settled selection kept advancing past every given settled header for more than the certificate validity (deferred since %d, frontier %d)", e.settledDeferredSince, frontier))
	}
	return nil
}

// errRegistryHistoryNotHeld marks a persisted registry walk read whose record
// this node's storage does not hold: a stored header, its nonce index or a
// writer record that is not found, in the native store or in this node's
// DRWA replay archive, as below a shuffled-in node's first stored header or
// after epoch cleaning. It is joined to the node-local fault at the read
// itself. A store read error, a closed or closing store, a configuration or
// identity fault, or a stored record that is not the committed one never
// carries it.
var errRegistryHistoryNotHeld = errors.New("DRWA registry history record is not held by this node")

// errRegistrySnapshotNotCurrent marks a persisted registry snapshot that was
// not taken at this node's current settled selection: the selection has not
// reached the given header, was reset (a changed revision, a lower selection
// or a replacement since the last snapshot), or its selection, writer
// revision or deployment identity changed during the read. It is transient
// and holds the window. A selection that names another hash at the given
// height conflicts with the given committed header and never carries it.
var errRegistrySnapshotNotCurrent = errors.New("DRWA registry snapshot is not at this node's current settled selection")

// registryHistoryNotHeld reports a native storage read that found no record.
// A missing storage unit is this node's configuration, and a closed or
// closing store is this node's store fault, never an absent record.
func registryHistoryNotHeld(err error) bool {
	return drwa.NativeHistoryNotHeld(err) && !errors.Is(err, storage.ErrPersisterAccess) &&
		!errors.Is(err, storage.ErrDBIsClosed) && !errors.Is(err, leveldb.ErrClosed) &&
		!errors.Is(err, dataRetriever.ErrNoSuchStorageUnit) && !errors.Is(err, dataRetriever.ErrStorerNotFound)
}

// registryStoreReadFault is a persisted registry walk read that failed on this
// node's storage without finding the record absent. A missing storage unit
// keeps its own cause (this node's configuration). Every other failure,
// including a store that is closed or closing, is one store fault carrying
// storage.ErrPersisterAccess; the caller makes it node-local. A closing store
// is named storage.ErrDBIsClosed only: goleveldb's ErrClosed is the confined
// fault of the DRWA history store's own database (nativeHistoryFaultConfined),
// and this read is of block storage.
func registryStoreReadFault(err error) error {
	switch {
	case errors.Is(err, dataRetriever.ErrNoSuchStorageUnit), errors.Is(err, dataRetriever.ErrStorerNotFound):
		return err
	case errors.Is(err, leveldb.ErrClosed):
		return fmt.Errorf("%w: %w (%v)", storage.ErrPersisterAccess, storage.ErrDBIsClosed, err)
	case errors.Is(err, storage.ErrPersisterAccess):
		return err
	}
	return fmt.Errorf("%w: %w", storage.ErrPersisterAccess, err)
}

// registryOriginsUnknown reports a persisted shard's registry snapshot
// refusal for finality import whose registry origins are unknown, so the
// caller keeps every window and registry reference and releases nothing (as
// the legacy journal's preserveWindow). Only two refusals hold: a record this
// node does not hold (errRegistryHistoryNotHeld) and a snapshot not taken at
// this node's current selection (errRegistrySnapshotNotCurrent). Every other
// refusal, deterministic or node-local, is returned to the caller and stops
// as a window fault. A deferral or pending read keeps its own handling, and a
// native start never holds. A successful snapshot ends the hold. The hold is
// logged once per episode, with fixed fields only.
// Disk stays bounded by the native history's own limits. In the separate
// window store (selected entries and bytes, shipped 64 / 8 MiB) a new pin at
// capacity is the confined capacity refusal (errNativeWindowCapacity,
// degraded native history), not a stop. The legacy journal keeps its frame
// bound, where any window fault stops the node, as before.
// Called with windowMu held.
func (e *drwaFinalityEvidence) registryOriginsUnknown(err error, step string, header data.HeaderHandler) bool {
	if err == nil {
		e.registryOriginsUnknownHeld = false
		return false
	}
	if e.persistedRegistryShard == nil || !errors.Is(err, drwa.ErrFinalityImport) ||
		errors.Is(err, errSettledSelectionAdvanced) || errors.Is(err, vm.ErrDRWANativeWorkPending) {
		return false
	}
	var readerClass string
	switch {
	case errors.Is(err, errRegistryHistoryNotHeld):
		readerClass = "node-local-not-held"
	case errors.Is(err, errRegistrySnapshotNotCurrent):
		readerClass = "selection-not-current"
	default:
		return false
	}
	if !e.registryOriginsUnknownHeld {
		e.registryOriginsUnknownHeld = true
		var nonce uint64
		if !check.IfNil(header) {
			nonce = header.GetNonce()
		}
		log.Warn("DRWA registry origins unknown on a persisted shard: native window release withheld",
			"step", step, "settled nonce", nonce, "reader class", readerClass, "reader sentinel", "finality-import",
			"bound", "native history capacity, then confined degraded")
	}
	return true
}

// The settled header commits the last notarized result. Select the detached
// root from it, and check the native selector again before returning.
func (e *drwaFinalityEvidence) registryWindowSnapshot(header data.HeaderHandler, hash []byte) (uint64, map[string]struct{}, error) {
	h := e.history
	if e.persistedRegistryShard != nil {
		if check.IfNil(header) {
			return 0, nil, drwa.ErrFinalityImport
		}
		digest, err := core.CalculateHash(e.marshaller, e.hasher, header)
		if err != nil || header.GetShardID() != *e.persistedRegistryShard || !bytes.Equal(digest, hash) {
			return 0, nil, vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
		}
		return e.persistedRegistryWindowSnapshot(header.GetNonce(), hash)
	}
	if h == nil || h.registrationSettledHead == nil || e.registryOrigins == nil || check.IfNil(header) {
		var selectedNonce uint64
		var selectedHash []byte
		if h != nil && h.registrationSettledHead != nil {
			selectedNonce, selectedHash = h.registrationSettledHead()
		}
		log.Error("DRWA registry window snapshot wiring refused", "history bound", h != nil,
			"settled reader bound", h != nil && h.registrationSettledHead != nil,
			"origin reader bound", e.registryOrigins != nil, "header bound", !check.IfNil(header),
			"selected nonce", selectedNonce, "selected hash", fmt.Sprintf("%x", selectedHash))
		return 0, nil, vm.DRWAConfigFault("registryWindowSnapshot")
	}
	// The selected header's shard and result are committed content. A bad
	// shape is a deterministic refusal, not this node's configuration fault.
	nonce, selected := h.registrationSettledHead()
	if header.GetShardID() != h.shard {
		log.Error("DRWA registry window foreign settled header", "selected nonce", nonce,
			"selected hash", fmt.Sprintf("%x", selected), "header hash", fmt.Sprintf("%x", hash),
			"header shard", header.GetShardID(), "history shard", h.shard)
		return 0, nil, drwa.ErrFinalityImport
	}
	if nonce > header.GetNonce() {
		return 0, nil, vm.DRWAContextChanged(errSettledSelectionAdvanced)
	}
	if nonce != header.GetNonce() || !bytes.Equal(selected, hash) {
		return 0, nil, vm.DRWAContextChanged(nil)
	}
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil {
		log.Error("DRWA registry window result read refused", "selected nonce", nonce,
			"selected hash", fmt.Sprintf("%x", selected), "header hash", fmt.Sprintf("%x", hash),
			"reader class", "deterministic", "reader sentinel", "base-result-refused")
		return 0, nil, vm.DRWAMarkNodeLocal(err)
	}
	if check.IfNil(result) || result.GetHeaderNonce() >= nonce ||
		len(result.GetRootHash()) != e.hasher.Size() || len(result.GetHeaderHash()) != e.hasher.Size() {
		log.Error("DRWA registry window result shape refused", "selected nonce", nonce,
			"selected hash", fmt.Sprintf("%x", selected), "header hash", fmt.Sprintf("%x", hash))
		return 0, nil, drwa.ErrFinalityImport
	}
	origins, err := e.registryOrigins(bytes.Clone(result.GetRootHash()))
	if err != nil {
		// The Round 57 fault log lost the selected hash and source fault.
		// Keep the cause in the returned error, but log only fixed codes:
		// store diagnostics can contain host paths or trie key material.
		readerClass := "deterministic"
		switch vm.ClassOfDRWAError(err) {
		case vm.DRWANodeLocal:
			readerClass = "node-local"
		case vm.DRWAPending:
			readerClass = "pending"
		}
		readerSentinel := "unclassified"
		switch {
		case errors.Is(err, drwa.ErrInvalidRegistryDelta):
			readerSentinel = "invalid-registry-delta"
		case errors.Is(err, drwa.ErrFinalityImport):
			readerSentinel = "finality-import"
		case readerClass == "pending":
			readerSentinel = "native-work-pending"
		case errors.Is(err, vm.ErrDRWAExecution):
			readerSentinel = "execution-unavailable"
		}
		readerFault := "content"
		switch {
		case core.IsGetNodeFromDBError(vm.DRWAOriginalError(err)):
			readerFault = "trie-node-unavailable"
		case errors.Is(err, core.ErrDBIsClosed):
			readerFault = "store-closed"
		case readerClass == "node-local":
			readerFault = "local-read"
		case readerClass == "pending":
			readerFault = "pending-read"
		}
		log.Error("DRWA registry window origin read refused", "selected nonce", nonce,
			"selected hash", fmt.Sprintf("%x", selected), "header hash", fmt.Sprintf("%x", hash),
			"result root", fmt.Sprintf("%x", result.GetRootHash()), "reader class", readerClass,
			"reader sentinel", readerSentinel, "reader error code", readerFault)
	}
	afterNonce, afterHash := h.registrationSettledHead()
	if afterNonce > nonce {
		return 0, nil, vm.DRWAContextChanged(errors.Join(
			fmt.Errorf("%w: nonce %d to %d", errSettledSelectionAdvanced, nonce, afterNonce), err))
	}
	if afterNonce != nonce || !bytes.Equal(afterHash, hash) {
		return 0, nil, vm.DRWAContextChanged(err)
	}
	if err != nil {
		return 0, nil, vm.DRWAMarkNodeLocal(fmt.Errorf("registry origin root %x: %w", result.GetRootHash(), err))
	}
	if origins == nil {
		return 0, nil, vm.DRWAConfigFault("registryWindowSnapshot origins")
	}
	return result.GetHeaderNonce(), origins, nil
}

func (e *drwaFinalityEvidence) persistedRegistryWindowSnapshot(nonce uint64, hash []byte) (uint64, map[string]struct{}, error) {
	e.persistedRegistryMu.Lock()
	defer e.persistedRegistryMu.Unlock()

	h := e.history
	if h == nil || h.registrationSettledHead == nil || e.persistedRegistryOrigins == nil {
		return 0, nil, vm.DRWAConfigFault("persistedRegistryWindowSnapshot", drwa.ErrFinalityImport)
	}
	selectedNonce, selectedHash, revision := e.persistedRegistrySelection()
	previous := e.persistedRegistryProof
	// A changed revision, regression or replacement of the selection since
	// the last snapshot is a reset, never a forward settlement.
	reset := previous != nil && (previous.revision != revision || selectedNonce < previous.headNonce ||
		(selectedNonce == previous.headNonce && !bytes.Equal(selectedHash, previous.headHash)))
	if reset {
		e.persistedRegistryProof, previous = nil, nil
	}
	if selectedNonce > nonce && !reset {
		return 0, nil, fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errSettledSelectionAdvanced)
	}
	if nonce == selectedNonce && !bytes.Equal(hash, selectedHash) {
		// The selection names another header at the given height.
		return 0, nil, drwa.ErrFinalityImport
	}
	if nonce != selectedNonce {
		return 0, nil, fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errRegistrySnapshotNotCurrent)
	}
	// A failed read or changed selection must never publish the old snapshot.
	e.persistedRegistryProof = nil
	identity := h.deployment()
	if identity == nil {
		return 0, nil, h.deploymentFault()
	}
	writers, err := e.persistedRegistryWriterView()
	if err != nil {
		return 0, nil, err
	}
	remaining := h.nativeReadBytes()
	header, err := e.canonicalStoredHeader(h, hash, &remaining, selectedHistoryRegistry)
	if err != nil {
		return 0, nil, vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
	}
	if header.GetNonce() != nonce {
		return 0, nil, vm.DRWALocalRecordFault("persisted registry selected header", drwa.ErrFinalityImport)
	}
	if previous != nil && (previous.identity != identity || previous.writers != writers ||
		!bytes.Equal(previous.genesis, h.genesis) ||
		!bytes.Equal(previous.genesisHash, h.genesisHash)) {
		previous = nil
	}
	if previous == nil || previous.headNonce != nonce {
		previous, err = e.readPersistedRegistrySnapshot(header, hash, identity, previous, writers.writer)
		if err != nil {
			return 0, nil, err
		}
	}
	afterNonce, afterHash, afterRevision := e.persistedRegistrySelection()
	if afterNonce > nonce && afterRevision == revision {
		return 0, nil, fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errSettledSelectionAdvanced)
	}
	if h.deployment() == nil {
		return 0, nil, h.deploymentFault()
	}
	afterWriters, err := e.persistedRegistryWriterView()
	if err != nil {
		return 0, nil, err
	}
	if afterNonce == nonce && !bytes.Equal(afterHash, hash) {
		return 0, nil, drwa.ErrFinalityImport
	}
	if afterWriters != writers || afterNonce != nonce || revision != afterRevision || h.deployment() != identity {
		return 0, nil, fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errRegistrySnapshotNotCurrent)
	}
	previous.revision, previous.writers = revision, writers
	e.persistedRegistryProof = previous
	return previous.resultNonce, previous.origins, nil
}

func (e *drwaFinalityEvidence) persistedRegistrySelection() (uint64, []byte, uint64) {
	if e.persistedRegistrySelect != nil {
		return e.persistedRegistrySelect()
	}
	nonce, hash := e.history.registrationSettledHead()
	return nonce, hash, 0
}

func (e *drwaFinalityEvidence) readPersistedRegistrySnapshot(header data.HeaderHandler, hash []byte,
	identity *drwa.DeploymentIdentity, prefix *persistedRegistrySnapshot, writer persistedRegistryWriter) (*persistedRegistrySnapshot, error) {
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil || check.IfNil(result) || result.GetHeaderNonce() >= header.GetNonce() ||
		len(result.GetRootHash()) != e.hasher.Size() || len(result.GetHeaderHash()) != e.hasher.Size() {
		return nil, vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
	}
	if prefix != nil && result.GetHeaderNonce() < prefix.resultNonce {
		prefix = nil
	}
	reused, err := e.verifyPersistedRegistryHistory(header, hash, result, prefix, writer)
	if err != nil {
		return nil, persistedRegistryWalkFault(err)
	}
	var origins map[string]struct{}
	if reused && bytes.Equal(prefix.resultRoot, result.GetRootHash()) {
		origins = prefix.origins
	} else {
		origins, err = e.persistedRegistryOrigins(bytes.Clone(result.GetRootHash()))
		if err != nil || origins == nil {
			return nil, vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
		}
	}
	return &persistedRegistrySnapshot{
		headNonce: header.GetNonce(), headHash: bytes.Clone(hash), identity: identity,
		genesis: bytes.Clone(e.history.genesis), genesisHash: bytes.Clone(e.history.genesisHash),
		resultNonce: result.GetHeaderNonce(), resultHash: bytes.Clone(result.GetHeaderHash()),
		resultRoot: bytes.Clone(result.GetRootHash()), origins: origins,
	}, nil
}

// persistedRegistryWalkFault classes a refusal of the persisted registry walk.
// The walk reads only this node's own stored chain, and only a persisted
// start runs it, so a refusal of that chain (bytes that hash to their keys
// but fail its nonce, chain, construction, integrity, result or genesis
// checks) is this node's inconsistency between its storage and its own
// selection, not a refusal identical on every node: node-local, and the
// window advance stops (Architecture AR-18-Q03, C-16). The walk's own cause
// and sentinels are kept. Node-local and pending refusals keep their class.
func persistedRegistryWalkFault(err error) error {
	if vm.ClassOfDRWAError(err) != vm.DRWADeterministic {
		return err
	}
	return vm.DRWALocalRecordFault("persisted registry walk", drwa.ErrFinalityImport, err)
}

func (e *drwaFinalityEvidence) registryConsumer(hash []byte) []byte {
	return e.hasher.Compute("DRWA/native-registry-origin/1:" + string(hash))
}

// RegistrySettlementReady is queried only by DRWA registry operations.
// Recovering native selection cannot accidentally activate a legacy writer.
func (e *drwaFinalityEvidence) RegistrySettlementReady() error {
	if e.persistedRegistryShard == nil {
		return nil
	}
	h := e.history
	if h == nil || h.registrationSettledHead == nil || e.persistedRegistryOrigins == nil {
		return vm.DRWAConfigFault("RegistrySettlementReady", drwa.ErrFinalityImport)
	}
	nonce, hash := h.registrationSettledHead()
	hash = bytes.Clone(hash)
	for {
		_, _, err := e.persistedRegistryWindowSnapshot(nonce, hash)
		if err == nil {
			return nil
		}
		if errors.Is(err, vm.ErrDRWANativeWorkPending) {
			return err
		}
		// EXT-5: the fork detector settled a newer header between this read
		// and the snapshot's own selection. That is not an execution fault:
		// read again at the newer selection. Each retry needs strictly newer
		// settlement, which advances at most once per native block.
		if !errors.Is(err, errSettledSelectionAdvanced) {
			// Every input of this check is this node's own: its fork
			// detector's settled selection (read above and again in the
			// snapshot), its stored header, nonce index and writer records
			// at that selection, its deployment identity and its registry
			// origins at the selected result root. No transaction or peer
			// input enters, and validators executing the same block can hold
			// different settled selections. So no snapshot refusal is decided
			// by committed state and the transaction alone (vm/drwaErrorClass.go),
			// not even one of the selected header's content: each is this
			// node's readiness fault, as the walk below the head
			// (persistedRegistryWalkFault) and the non-persisted genesis
			// checks of acceptedNativeGenesisPreservingErrors. It fails the
			// block (never a public refusal) and keeps every cause.
			return vm.DRWALocalRecordFault("RegistrySettlementReady", drwa.ErrFinalityImport, err)
		}
		next, nextHash := h.registrationSettledHead()
		if next <= nonce {
			// G-2 (error class rules r2 1.2): the snapshot saw a newer
			// settlement than this node's head reports yet. Every node
			// reads at the same settled selection once this one catches
			// up, so this is pending work of this node: the block attempt
			// fails and is retried, never a stop, never latched. Every
			// other snapshot error above keeps its stop (a conflicting hash
			// at the same height, a lower selection, a revision change).
			return drwa.NativeWorkPending(err)
		}
		nonce, hash = next, bytes.Clone(nextHash)
	}
}

func (e *drwaFinalityEvidence) registryRetentionShard() (uint32, bool) {
	if e.persistedRegistryShard != nil {
		return *e.persistedRegistryShard, true
	}
	if e.registryOrigins != nil {
		return e.history.shard, true
	}
	return 0, false
}

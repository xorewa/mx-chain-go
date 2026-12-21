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
	"github.com/multiversx/mx-chain-go/vm"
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
		return persistedRegistryWriterView{}, drwa.ErrFinalityImport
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
// native-window fault. Called with windowMu held.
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
			return 0, nil, drwa.ErrFinalityImport
		}
		return e.persistedRegistryWindowSnapshot(header.GetNonce(), hash)
	}
	if h == nil || h.registrationSettledHead == nil || e.registryOrigins == nil ||
		check.IfNil(header) || header.GetShardID() != h.shard {
		return 0, nil, vm.DRWAConfigFault("registryWindowSnapshot")
	}
	nonce, selected := h.registrationSettledHead()
	if nonce > header.GetNonce() {
		return 0, nil, vm.DRWAContextChanged(errSettledSelectionAdvanced)
	}
	if nonce != header.GetNonce() || !bytes.Equal(selected, hash) {
		return 0, nil, vm.DRWAContextChanged(nil)
	}
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil || check.IfNil(result) || result.GetHeaderNonce() >= nonce ||
		len(result.GetRootHash()) != e.hasher.Size() || len(result.GetHeaderHash()) != e.hasher.Size() {
		return 0, nil, vm.DRWAConfigFault("registryWindowSnapshot")
	}
	origins, err := e.registryOrigins(bytes.Clone(result.GetRootHash()))
	if err != nil || origins == nil {
		return 0, nil, vm.DRWAConfigFault("registryWindowSnapshot")
	}
	afterNonce, afterHash := h.registrationSettledHead()
	if afterNonce > nonce {
		return 0, nil, vm.DRWAContextChanged(errSettledSelectionAdvanced)
	}
	if afterNonce != nonce || !bytes.Equal(afterHash, hash) {
		return 0, nil, vm.DRWAContextChanged(nil)
	}
	return result.GetHeaderNonce(), origins, nil
}

func (e *drwaFinalityEvidence) persistedRegistryWindowSnapshot(nonce uint64, hash []byte) (uint64, map[string]struct{}, error) {
	e.persistedRegistryMu.Lock()
	defer e.persistedRegistryMu.Unlock()

	h := e.history
	if h == nil || h.registrationSettledHead == nil || e.persistedRegistryOrigins == nil {
		return 0, nil, drwa.ErrFinalityImport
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
	if nonce != selectedNonce || !bytes.Equal(hash, selectedHash) {
		return 0, nil, drwa.ErrFinalityImport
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
	header, err := e.canonicalStoredHeader(h, hash, &remaining)
	if identity == nil || err != nil || header.GetNonce() != nonce {
		return 0, nil, drwa.ErrFinalityImport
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
	if err != nil || afterWriters != writers || afterNonce != nonce || !bytes.Equal(afterHash, hash) ||
		revision != afterRevision || h.deployment() != identity {
		return 0, nil, drwa.ErrFinalityImport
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
		return nil, drwa.ErrFinalityImport
	}
	if prefix != nil && result.GetHeaderNonce() < prefix.resultNonce {
		prefix = nil
	}
	reused, err := e.verifyPersistedRegistryHistory(header, hash, result, prefix, writer)
	if err != nil {
		return nil, err
	}
	var origins map[string]struct{}
	if reused && bytes.Equal(prefix.resultRoot, result.GetRootHash()) {
		origins = prefix.origins
	} else {
		origins, err = e.persistedRegistryOrigins(bytes.Clone(result.GetRootHash()))
		if err != nil || origins == nil {
			return nil, drwa.ErrFinalityImport
		}
	}
	return &persistedRegistrySnapshot{
		headNonce: header.GetNonce(), headHash: bytes.Clone(hash), identity: identity,
		genesis: bytes.Clone(e.history.genesis), genesisHash: bytes.Clone(e.history.genesisHash),
		resultNonce: result.GetHeaderNonce(), resultHash: bytes.Clone(result.GetHeaderHash()),
		resultRoot: bytes.Clone(result.GetRootHash()), origins: origins,
	}, nil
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
		// EXT-5: the fork detector settled a newer header between this read
		// and the snapshot's own selection. That is not an execution fault:
		// read again at the newer selection. Each retry needs strictly newer
		// settlement, which advances at most once per native block.
		if !errors.Is(err, errSettledSelectionAdvanced) {
			return vm.DRWALocalRecordFault("RegistrySettlementReady", err)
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

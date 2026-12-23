package drwa

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrInitialShardCanonicalHistoryUnavailable refuses use of the metachain-only
// history method at a shard locus. Shard INITIAL must use the joined selected
// predecessor, detached history and release-continuity route.
var ErrInitialShardCanonicalHistoryUnavailable = fmt.Errorf("%w: authoritative shard INITIAL history unavailable", ErrFinalityImport)

// nativeInitialShardHistoryData is a detached, read-only observation, not a
// certificate or a new release representation. The metachain tip and last
// executed result are the native context selector's existing identities.
// Neither a retained-header path nor the authenticated trie data establishes
// the canonicality of the selected context or original executable continuity.
type nativeInitialShardHistoryData struct {
	binding NativeInitialPlaneBinding
	anchor  *metaRegistryAnchor
}

// nativeInitialShardMetaReader uses only the durable original retention
// reader, never a pool or an ordinary-storage fallback. Every requested hash
// and record is charged to this invocation's admitted evidence ceiling.
type nativeInitialShardMetaReader struct {
	owner     *FinalityImport
	source    RetainedMetaHeaderReader
	remaining int
	fullDepth bool
	// notHeld: the last read's retention owner reported no record; corrupt:
	// its bytes did not hash to the committed identity.
	notHeld, corrupt bool
}

// readWalk is read for the full-depth walk's ancestors (resume and its
// spilled carriers): a header the retention owner reports absent is history
// this node does not hold (OQ-1 (B), nativeInitialHistoryAvailability.go).
// The anchor reads of the executing block's own references keep read.
func (r *nativeInitialShardMetaReader) readWalk(hash []byte) ([]byte, error) {
	raw, err := r.read(hash)
	if err != nil && r.notHeld {
		return nil, errors.Join(err, initialHistoryUnavailable())
	}
	if err != nil && r.corrupt {
		return nil, InitialHistoryCorruptFault(err)
	}
	return raw, err
}

// readAnchor is read with its own per-record allowance (R-6): an anchor read
// of the executing block's references is bounded by the per-type bound, their
// number by the executing header.
func (r *nativeInitialShardMetaReader) readAnchor(hash []byte) ([]byte, error) {
	r.remaining = NativeRecordStepBytes(r.owner.args.Hasher.Size())
	return r.read(hash)
}

func (r *nativeInitialShardMetaReader) read(hash []byte) ([]byte, error) {
	if len(hash) != r.owner.args.Hasher.Size() || r.owner.args.RecipientEvidenceBytes <= len(hash) {
		return nil, ErrFinalityImport
	}
	if r.remaining <= len(hash) {
		return nil, ErrInitialHistoryIncomplete
	}
	raw, err := r.source.RetainedMetaHeader(bytes.Clone(hash))
	r.notHeld, r.corrupt = err != nil && nativeHistoryNotHeld(err), false
	if err != nil || len(raw) == 0 {
		// The hash names a committed metachain header. Whether this node
		// still retains it (retention window, pruning, durable replay
		// archive, a revoked window) is this node's own storage: node-local.
		return nil, vm.DRWALocalRecordFault("retained metachain header", ErrFinalityImport, err)
	}
	if !bytes.Equal(r.owner.args.Hasher.Compute(string(raw)), hash) {
		// Bytes that do not hash to the committed identity are a local
		// storage fault, not a fact of the chain: node-local.
		r.corrupt = true
		return nil, vm.DRWALocalRecordFault("retained metachain header bytes", ErrFinalityImport)
	}
	if len(raw) > NativeHeaderMaxBytes {
		// An authenticated committed record over the per-type bound (R-6,
		// nativeRecordBounds.go; identical on every node) is decided by
		// committed data alone: deterministic.
		return nil, ErrFinalityImport
	}
	if len(raw) > r.remaining-len(hash) {
		return nil, ErrInitialHistoryIncomplete
	}
	r.remaining -= len(hash) + len(raw)
	return bytes.Clone(raw), nil
}

// nativeInitialShardHistoryBinding resolves the same authenticated genesis,
// local prior and evaluated header used by the existing INITIAL predicate.
// This is deliberately independent of a proposed metachain history.
func (f *FinalityImport) nativeInitialShardHistoryBinding(header *HeaderTimeContext) (NativeInitialPlaneBinding, error) {
	var none NativeInitialPlaneBinding
	if f == nil || f.args.SelfShardID == core.MetachainShardId || f.holderPrior == nil ||
		header == nil || !f.initialProfileConstructionAllowed() {
		return none, ErrFinalityImport
	}
	binding, err := f.nativeInitialCandidate(header)
	if err != nil {
		return none, err
	}
	binding, err = f.bindInitialDeployment(binding)
	if err != nil {
		return none, err
	}
	binding, err = f.bindNativeShardNetworkGenesis(binding)
	if err != nil {
		return none, err
	}
	if err = f.verifyNativeShardInitialLocalGenesis(binding); err != nil {
		return none, err
	}
	return binding, nil
}

// verifyNativeInitialShardHistoryData is the detached data half of the joined
// authoritative history verifier. The cross-notarized predecessor identity
// MUST come from the installed selected-context owner, not from an operation,
// a pool, or the latest known metachain header. This helper alone cannot admit
// INITIAL; its caller separately rechecks release and selected continuity.
func (f *FinalityImport) verifyNativeInitialShardHistoryData(header *HeaderTimeContext,
	expected NativeInitialPlaneBinding, crossNotarizedPredecessor []byte) error {
	binding, err := f.nativeInitialShardHistoryBinding(header)
	if err != nil {
		if err == ErrFinalityImport {
			return err
		}
		return errors.Join(ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !binding.equal(expected) {
		return ErrFinalityImport
	}
	source, ok := f.args.Source.(RetainedMetaHeaderReader)
	if !ok || check.IfNil(source) || f.args.RecipientEvidenceBytes <= 0 {
		return ErrFinalityImport
	}
	hash, raw, _, err := f.ExecutingBlock()
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(hash, binding.Executing) {
		// The binding was observed from this node's executing block in this
		// invocation; an unavailable or other executing block is this
		// node's block lifecycle: node-local.
		return vm.DRWAKeepClass(err, vm.DRWAConfigFault("executing block", ErrFinalityImport, err))
	}
	candidate := &block.HeaderV3{}
	if err = f.args.Marshaller.Unmarshal(candidate, raw); err != nil {
		return errors.Join(ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if candidate.ShardID != binding.Shard ||
		!bytes.Equal(candidate.PrevHash, binding.Predecessor) ||
		len(candidate.MetaBlockHashes) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return ErrFinalityImport
	}
	// R-6 per-record metering: each anchor read is bounded by the per-type
	// bound; their number by the executing header (at most
	// MaxMetaHeadersAllowedInOneShardBlock references and one predecessor).
	reader := &nativeInitialShardMetaReader{owner: f, source: source, fullDepth: true}
	if len(raw) > NativeHeaderMaxBytes {
		return ErrFinalityImport
	}
	crossNotarizedPredecessor = bytes.Clone(crossNotarizedPredecessor)
	predecessor, err := reader.readAnchor(crossNotarizedPredecessor)
	if err != nil {
		return err
	}
	references := make([][]byte, 0, len(candidate.MetaBlockHashes))
	for _, ref := range candidate.MetaBlockHashes {
		reference, err := reader.readAnchor(ref)
		if err != nil {
			return err
		}
		references = append(references, reference)
	}
	selector, err := newNativeMetaContext(f.args.Marshaller, f.args.Hasher, f.args.Validator)
	if err != nil {
		return err
	}
	anchor, err := selector.selectAnchor(hash, raw, crossNotarizedPredecessor, predecessor, references)
	if err != nil {
		return errors.Join(ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	history := nativeInitialShardHistoryData{binding: binding, anchor: anchor}
	// R-8 M1: a shard node holds only the metachain genesis state (genesis
	// creation writes it into the shard's own accounts storage); it never
	// holds later metachain state, so no later metachain root is opened
	// here. The INITIAL minimum inventory and the plane-head absence at the
	// metachain genesis root are verified by bindNativeShardNetworkGenesis
	// (nativeInitialPlane.go, the GenesisRoot read) through
	// nativeInitialShardHistoryBinding above, in this invocation, on the
	// same root: bindInitialDeployment binds GenesisRoot to the deployment
	// genesis header, and the walk requires that exact header at its
	// genesis step (nativeInitialShardCursor.go, isGenesis). Every later
	// committed metachain state keeps them unchanged by the metachain store
	// freeze installed after genesis (state/networkPlaneHeadProtection.go:
	// the head key and the minimum keys refuse every write), enforced by
	// every metachain validator in consensus; the retained, hash-linked
	// header walk binds every later header and root to that chain.
	if err = reader.verify(history, func([]byte, bool) error { return nil }); err != nil {
		if errors.Is(err, vm.ErrDRWANativeWorkPending) {
			f.logInitialShardHistoryPending(candidate.Nonce)
		}
		return fmt.Errorf("%w: %w", ErrFinalityImport, err)
	}
	// Re-observe the original local context across all detached reads. The
	// same checks passed above in this invocation on the same committed
	// data; a change now is this node's own state changing under the read.
	after, err := f.nativeInitialShardHistoryBinding(header)
	if err != nil {
		// This exact binding succeeded above. Its failure now proves the
		// same node's observed execution context changed during this walk.
		return vm.DRWAContextChanged(errors.Join(ErrFinalityImport, err))
	}
	if !after.equal(binding) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	afterHash, afterRaw, _, err := f.ExecutingBlock()
	if err != nil {
		return errors.Join(ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(afterHash, hash) || !bytes.Equal(afterRaw, raw) {
		return vm.DRWAContextChanged(ErrFinalityImport)
	}
	return nil
}

// logInitialShardHistoryPending is one line per attempt that this node must
// retry because its INITIAL shard history cursor has not reached genesis.
func (f *FinalityImport) logInitialShardHistoryPending(nonce uint64) {
	f.initialShardHistoryMu.Lock()
	var next []byte
	var reached uint64
	if cursor := f.initialShardHistory; cursor != nil {
		next = cursor.Next
		if cursor.child != nil {
			reached = cursor.child.GetNonce()
		}
	}
	f.initialShardHistoryMu.Unlock()
	nativeWorkLog.Warn("DRWA INITIAL shard history pending on this node, the block is retried",
		"nonce", nonce, "cursor meta nonce", reached, "cursor next", next)
}

// verify checks the whole retained metachain ancestry through accepted
// genesis, and every committed root through the tip's last execution result.
// The unexecuted suffix cannot establish any state. A missing result, missing
// historical trie or incomplete prefix is a refusal, not empty history.
func (r *nativeInitialShardMetaReader) verify(history nativeInitialShardHistoryData,
	verifyRoot func([]byte, bool) error) error {
	r.owner.initialShardHistoryMu.Lock()
	if !r.owner.initialPlaneCompositeActive && r.owner.initialShardHistory != nil && r.owner.initialShardHistory.Completed {
		r.owner.initialShardHistory = nil
	}
	r.owner.initialShardHistoryMu.Unlock()
	for step := 0; step < NativeInitialHistoryStepsPerInvocation; step++ {
		// R-6 per-step metering: every step may read one retained header and
		// one spilled carrier, each within the per-type bound, so a caught-up
		// block completes in one attempt with production-size headers.
		r.remaining = 2 * NativeRecordStepBytes(r.owner.args.Hasher.Size())
		before := r.remaining
		err := r.resume(history, verifyRoot)
		if !errors.Is(err, ErrInitialHistoryIncomplete) {
			// OQ-1 (B): the one policy point (the retention owner's).
			return r.owner.initialHistoryPolicy(InitialHistoryWalkShardMeta, err)
		}
		if r.remaining == before {
			break // no record fits the remaining invocation budget
		}
	}
	// The walk starts at this node's own persisted cursor (resume, or the
	// cold-open replay of its saved checkpoint) and advances at most the
	// per-invocation steps and budget. Whether this invocation completes
	// depends on how far this node has progressed, not on committed data:
	// node-local work this node completes by retrying (pending, never
	// latched). The sentinel is kept, so the composite deferral and the retry
	// loops still see it (errors.Is).
	return nativeWorkPending(ErrInitialHistoryIncomplete)
}

func initialShardMetaRootSpill(header data.HeaderHandler, hash []byte, spill *InitialCarriedStore,
	marshaller marshal.Marshalizer, size int) ([]byte, error) {
	// The spill is this node's own work store: its faults are classed at
	// source (initialCarriedSpillFault, node-local). Whether a carried result
	// is present, and its content, follow the authenticated selected headers
	// alone: those refusals are deterministic.
	raw, present, err := spill.Get(hash)
	if err != nil {
		return nil, err
	}
	if !header.IsHeaderV3() {
		if present {
			return nil, ErrFinalityImport
		}
		return initialShardMetaRoot(header, hash, nil, size)
	}
	if !present {
		return nil, ErrFinalityImport
	}
	result := &block.MetaExecutionResult{}
	if marshaller.Unmarshal(result, raw) != nil {
		// These bytes are this node's own encoding of an authenticated result.
		return nil, initialCarriedSpillFault("record bytes", nil)
	}
	root, err := initialShardMetaRoot(header, hash, map[string]*block.MetaExecutionResult{string(hash): result}, size)
	if err != nil {
		return nil, err
	}
	if err = spill.Delete(hash); err != nil {
		return nil, err
	}
	return root, nil
}

// A V3 header's root must come from its exact later carried native result.
// Legacy native headers commit their own roots; a V3 result cannot replace it.
func initialShardMetaRoot(header data.HeaderHandler, hash []byte, carried map[string]*block.MetaExecutionResult, size int) ([]byte, error) {
	result := carried[string(hash)]
	if !header.IsHeaderV3() {
		if result != nil || len(header.GetRootHash()) != size {
			return nil, ErrFinalityImport
		}
		return bytes.Clone(header.GetRootHash()), nil
	}
	if result == nil || len(result.GetRootHash()) != size || result.GetHeaderNonce() != header.GetNonce() ||
		result.GetHeaderRound() != header.GetRound() || result.GetHeaderEpoch() != header.GetEpoch() {
		return nil, ErrFinalityImport
	}
	delete(carried, string(hash))
	return bytes.Clone(result.GetRootHash()), nil
}

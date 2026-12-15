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
	"github.com/multiversx/mx-chain-go/state"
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
}

func (r *nativeInitialShardMetaReader) read(hash []byte) ([]byte, error) {
	if len(hash) != r.owner.args.Hasher.Size() || r.owner.args.RecipientEvidenceBytes <= len(hash) {
		return nil, ErrFinalityImport
	}
	if r.remaining <= len(hash) {
		return nil, ErrInitialHistoryIncomplete
	}
	raw, err := r.source.RetainedMetaHeader(bytes.Clone(hash))
	if err != nil || len(raw) == 0 || len(raw) > r.owner.args.RecipientEvidenceBytes-len(hash) ||
		!bytes.Equal(r.owner.args.Hasher.Compute(string(raw)), hash) {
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
	if err != nil || !binding.equal(expected) {
		return ErrFinalityImport
	}
	source, ok := f.args.Source.(RetainedMetaHeaderReader)
	if !ok || check.IfNil(source) || f.args.RecipientEvidenceBytes <= 0 {
		return ErrFinalityImport
	}
	hash, raw, _, err := f.ExecutingBlock()
	if err != nil || !bytes.Equal(hash, binding.Executing) {
		return ErrFinalityImport
	}
	candidate := &block.HeaderV3{}
	if f.args.Marshaller.Unmarshal(candidate, raw) != nil || candidate.ShardID != binding.Shard ||
		!bytes.Equal(candidate.PrevHash, binding.Predecessor) ||
		len(candidate.MetaBlockHashes) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return ErrFinalityImport
	}
	reader := &nativeInitialShardMetaReader{owner: f, source: source, remaining: f.args.RecipientEvidenceBytes, fullDepth: true}
	if len(raw) > reader.remaining {
		return ErrFinalityImport
	}
	reader.remaining -= len(raw)
	crossNotarizedPredecessor = bytes.Clone(crossNotarizedPredecessor)
	predecessor, err := reader.read(crossNotarizedPredecessor)
	if err != nil {
		return err
	}
	references := make([][]byte, 0, len(candidate.MetaBlockHashes))
	for _, ref := range candidate.MetaBlockHashes {
		reference, err := reader.read(ref)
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
		return ErrFinalityImport
	}
	history := nativeInitialShardHistoryData{binding: binding, anchor: anchor}
	minimum := initialProgrammeMinimum(f.args.MetaControlInitial.Minimum)
	if err = reader.verify(history, func(root []byte, _ bool) error {
		// The INITIAL minimum inventory is present and unchanged in
		// every authoritative committed meta state, not just genesis.
		return f.holderPrior.withNativeSystemTrie(root, true, func(tracker state.DataTrieTracker) error {
			actual, readErr := readMinimumGenesisItems(tracker.RetrieveValue)
			if readErr != nil || actual != minimum {
				return ErrFinalityImport
			}
			return f.holderPrior.requireNativeInitialNonmembership(tracker)
		})
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrFinalityImport, err)
	}
	// Re-observe the original local context across all detached reads.
	after, err := f.nativeInitialShardHistoryBinding(header)
	if err != nil || !after.equal(binding) {
		return ErrFinalityImport
	}
	afterHash, afterRaw, _, err := f.ExecutingBlock()
	if err != nil || !bytes.Equal(afterHash, hash) || !bytes.Equal(afterRaw, raw) {
		return ErrFinalityImport
	}
	return nil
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
		before := r.remaining
		err := r.resume(history, verifyRoot)
		if !errors.Is(err, ErrInitialHistoryIncomplete) {
			return err
		}
		if r.remaining == before {
			return err // no record fits the remaining invocation budget
		}
	}
	return ErrInitialHistoryIncomplete
}

func initialShardMetaRootSpill(header data.HeaderHandler, hash []byte, spill *InitialCarriedStore,
	marshaller marshal.Marshalizer, size int) ([]byte, error) {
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
		return nil, ErrFinalityImport
	}
	root, err := initialShardMetaRoot(header, hash, map[string]*block.MetaExecutionResult{string(hash): result}, size)
	if err != nil || spill.Delete(hash) != nil {
		return nil, ErrFinalityImport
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

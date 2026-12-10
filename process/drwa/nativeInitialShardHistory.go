package drwa

import (
	"bytes"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// ErrInitialShardCanonicalHistoryUnavailable is the INITIAL-only refusal
// until the original SP2-22 owner establishes the canonical metachain
// context of the evaluated shard header and authoritative history.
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
// reader, never a pool or an ordinary-storage fallback. All reads share the
// already admitted aggregate evidence allowance.
type nativeInitialShardMetaReader struct {
	owner     *FinalityImport
	source    RetainedMetaHeaderReader
	remaining int
}

func (r *nativeInitialShardMetaReader) read(hash []byte) ([]byte, error) {
	if len(hash) != r.owner.args.Hasher.Size() || r.remaining <= len(hash) {
		return nil, ErrFinalityImport
	}
	raw, err := r.source.RetainedMetaHeader(bytes.Clone(hash))
	if err != nil || len(raw) == 0 || len(raw) > r.remaining-len(hash) ||
		!bytes.Equal(r.owner.args.Hasher.Compute(string(raw)), hash) {
		return nil, ErrFinalityImport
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

// verifyNativeInitialShardHistoryData is the non-admitting data half of the
// future authoritative history verifier. The cross-notarized predecessor
// identity MUST come from the SP2-22 canonical context owner, not from an
// operation, a pool, or the latest known metachain header. Until that owner
// exists this helper has no admission caller; the factory refuses shard
// INITIAL history. No proposed history can change that refusal.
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
	reader := &nativeInitialShardMetaReader{owner: f, source: source, remaining: f.args.RecipientEvidenceBytes}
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
	f, b, a := r.owner, history.binding, history.anchor
	size := f.args.Hasher.Size()
	if a == nil || verifyRoot == nil || b.Shard != f.args.SelfShardID || b.Shard == core.MetachainShardId ||
		!bytes.Equal(a.candidateHash, b.Executing) || len(a.executedHash) != size ||
		len(a.root) != size || len(b.GenesisHash) != size || len(b.GenesisRoot) != size ||
		f.args.MetaControlInitial == nil || f.args.InitialPlaneDeploymentIdentity == nil {
		return ErrFinalityImport
	}
	deployment := f.args.InitialPlaneDeploymentIdentity()
	if deployment == nil || !bytes.Equal(deployment.GenesisHash(), b.GenesisHash) ||
		!bytes.Equal(deployment.Domain(), b.Domain) {
		return ErrFinalityImport
	}
	genesis := &block.MetaBlock{}
	if err := f.args.Marshaller.Unmarshal(genesis, deployment.Header()); err != nil ||
		!bytes.Equal(genesis.RootHash, b.GenesisRoot) || a.nonce < genesis.Nonce {
		return ErrFinalityImport
	}
	hash := bytes.Clone(a.metaHash)
	var child data.HeaderHandler
	carried := make(map[string]*block.MetaExecutionResult)
	foundAnchor := false
	for {
		raw, err := r.read(hash)
		if err != nil {
			return err
		}
		current, err := process.UnmarshalMetaHeader(f.args.Marshaller, raw)
		if err != nil || check.IfNil(current) {
			return ErrFinalityImport
		}
		encoded, err := f.args.Marshaller.Marshal(current)
		if err != nil || !bytes.Equal(encoded, raw) ||
			(child != nil && (current.GetNonce() >= child.GetNonce() || f.args.Validator.IsHeaderConstructionValid(child, current) != nil)) {
			return ErrFinalityImport
		}
		isGenesis := bytes.Equal(hash, b.GenesisHash)
		if isGenesis {
			if !bytes.Equal(raw, deployment.Header()) || len(carried) != 0 {
				return ErrFinalityImport
			}
		} else if current.GetNonce() <= genesis.Nonce ||
			!bytes.Equal(current.GetChainID(), f.args.MetaControlInitial.ChainID) || f.args.Integrity.Verify(current) != nil {
			return ErrFinalityImport
		}
		if !current.IsHeaderV3() && current.GetNonce() > a.nonce {
			return ErrFinalityImport
		}
		if current.GetNonce() <= a.nonce {
			root, err := initialShardMetaRoot(current, hash, carried, size)
			if err != nil {
				return err
			}
			if current.GetNonce() == a.nonce {
				if !bytes.Equal(hash, a.executedHash) || !bytes.Equal(root, a.root) ||
					current.GetEpoch() != a.epoch || current.GetRound() != a.round {
					return ErrFinalityImport
				}
				foundAnchor = true
			}
			if err = verifyRoot(root, isGenesis); err != nil {
				return err
			}
		}
		if isGenesis {
			if !foundAnchor {
				return ErrFinalityImport
			}
			return nil
		}
		for _, result := range current.GetExecutionResultsHandlers() {
			meta, ok := result.(*block.MetaExecutionResult)
			if !ok || meta == nil || meta.ExecutionResult == nil || meta.ExecutionResult.BaseExecutionResult == nil ||
				len(meta.GetHeaderHash()) != size || meta.GetHeaderNonce() <= genesis.Nonce ||
				meta.GetHeaderNonce() > a.nonce || meta.GetHeaderNonce() >= current.GetNonce() ||
				carried[string(meta.GetHeaderHash())] != nil {
				return ErrFinalityImport
			}
			carried[string(meta.GetHeaderHash())] = meta
		}
		child, hash = current, bytes.Clone(current.GetPrevHash())
	}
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

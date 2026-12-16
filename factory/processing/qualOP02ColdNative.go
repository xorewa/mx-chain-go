//go:build drwa_op02_qualification

package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/data/typeConverters"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool/headersCache"
	proofsCache "github.com/multiversx/mx-chain-go/dataRetriever/dataPool/proofsCache"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
)

type op02ColdNativeArgs struct {
	Storage        dataRetriever.StorageService
	Retention      storage.Storer
	Headers        op02ColdHeaders
	Selection      op02ColdSelection
	Identity       *drwa.DeploymentIdentity
	Marshaller     marshal.Marshalizer
	Hasher         hashing.Hasher
	Validator      process.HeaderConstructionValidator
	Integrity      process.HeaderIntegrityVerifier
	Nonce          typeConverters.Uint64ByteSliceConverter
	RecordBytes    int
	RetentionBytes int
	LocalActive    func(uint32, uint64) (bool, error)
}

// op02ColdNativeSource reconstructs the owning native reader from the copied
// shard header/result and retained-evidence units. It does not accept a P
// value; NativeSelectedMetaPredecessor derives that value by selected replay.
func op02ColdNativeSource(a op02ColdNativeArgs) (*drwaFinalityEvidence, drwa.NativeInitialPlaneBinding, error) {
	var none drwa.NativeInitialPlaneBinding
	if a.Storage == nil || a.Retention == nil || a.Identity == nil || a.Marshaller == nil ||
		a.Hasher == nil || a.Validator == nil || a.Integrity == nil || a.Nonce == nil ||
		a.LocalActive == nil || a.RecordBytes < a.Hasher.Size() || a.Selection.MaxReadBytes <= 0 ||
		a.RetentionBytes < a.Hasher.Size() || a.RetentionBytes > a.Selection.MaxReadBytes ||
		a.Headers.Parent == nil || a.Headers.Genesis == nil || a.Headers.S == nil || !a.Headers.SeenBReg ||
		!bytes.Equal(a.Headers.ParentHash, a.Headers.S.GetPrevHash()) {
		return nil, none, errOP02ColdCopy
	}
	results, err := a.Storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		return nil, none, errOP02ColdCopy
	}
	stored, err := results.GetFromEpoch(a.Headers.ParentHash, a.Headers.Parent.GetEpoch())
	if err != nil || len(stored) == 0 || len(stored) > a.Selection.MaxReadBytes {
		return nil, none, errOP02ColdCopy
	}
	result, err := process.UnmarshalShardExecutionResult(a.Marshaller, stored)
	if err != nil || result == nil || !bytes.Equal(result.GetHeaderHash(), a.Headers.ParentHash) ||
		result.GetHeaderNonce() != a.Headers.Parent.GetNonce() ||
		result.GetHeaderEpoch() != a.Headers.Parent.GetEpoch() ||
		result.GetHeaderRound() != a.Headers.Parent.GetRound() ||
		len(result.GetRootHash()) != a.Hasher.Size() {
		return nil, none, errOP02ColdCopy
	}
	chain, err := blockchain.NewBlockChain(disabled.NewAppStatusHandler())
	if err != nil || chain.SetGenesisHeader(a.Headers.Genesis) != nil {
		return nil, none, errOP02ColdCopy
	}
	chain.SetGenesisHeaderHash(a.Selection.Genesis)
	chain.SetLastExecutionInfo(a.Headers.Parent, result)
	maxEntries := min(a.RecordBytes, a.RetentionBytes) / a.Hasher.Size()
	progress := &op02ColdProgress{Storer: a.Retention, maxBytes: a.RetentionBytes}
	retention, err := newDRWAFinalityEvidenceRetention(progress, a.Hasher.Size(), maxEntries,
		a.RetentionBytes, false)
	if err != nil {
		return nil, none, errOP02ColdCopy
	}
	// Empty native pools force every successful read to come from the stopped
	// copy's writer units or authenticated retention. No network requester is
	// installed in this process.
	headersPool, err := headersCache.NewHeadersPool(config.HeadersPoolConfig{
		MaxHeadersPerShard: 1, NumElementsToRemoveOnEviction: 1})
	if err != nil {
		return nil, none, errOP02ColdCopy
	}
	source := &drwaFinalityEvidence{storage: a.Storage, headers: headersPool,
		proofs: proofsCache.NewProofsPool(1, 1), marshaller: a.Marshaller,
		hasher: a.Hasher, retention: retention}
	source.selectedMeta = &selectedMetaContextHistory{retention: retention, maxBytes: min(a.RetentionBytes, a.Selection.MaxReadBytes)}
	source.history = newNativeAcceptedHistory(source, chain, a.Validator, a.Integrity,
		a.Nonce, func() *drwa.DeploymentIdentity { return a.Identity },
		a.Selection.Shard, a.Selection.ChainID, a.Selection.MaxReadBytes)
	if source.history == nil {
		return nil, none, errOP02ColdCopy
	}
	source.history.localActivation = a.LocalActive
	binding, err := source.selectedMetaBinding(a.Selection.S)
	if err != nil || !bytes.Equal(binding.Predecessor, a.Headers.ParentHash) ||
		!bytes.Equal(binding.GenesisHash, a.Identity.GenesisHash()) {
		return nil, none, errOP02ColdCopy
	}
	return source, binding, nil
}

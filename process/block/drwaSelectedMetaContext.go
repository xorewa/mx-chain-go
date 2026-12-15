package block

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
)

func (sp *shardProcessor) selectedMetaNotarizedHash(header data.HeaderHandler, recorded []byte) ([]byte, error) {
	if check.IfNil(header) {
		return nil, process.ErrNilBlockHeader
	}
	hash, err := core.CalculateHash(sp.marshalizer, sp.hasher, header)
	if err != nil {
		return nil, err
	}
	if len(recorded) != 0 && !bytes.Equal(recorded, hash) {
		return nil, process.ErrBlockHashDoesNotMatch
	}
	return hash, nil
}

func (sp *shardProcessor) selectedMetaRecorder(header data.ShardHeaderHandler) process.DRWASelectedMetaContextHandler {
	if check.IfNil(sp.drwaFinalityImport) {
		return nil
	}
	owner, ok := sp.drwaFinalityImport.(process.DRWASelectedMetaContextHandler)
	if !ok || !owner.SelectedMetaContextActive(header) {
		return nil
	}
	return owner
}

func (sp *shardProcessor) captureSelectedMetaPredecessor(header data.ShardHeaderHandler, predecessor data.HeaderHandler, predecessorHash []byte) error {
	owner, ok := sp.drwaFinalityImport.(process.DRWASelectedMetaContextHandler)
	if !ok || check.IfNil(sp.drwaFinalityImport) {
		return nil
	}
	if candidate, ok := owner.(interface {
		SelectedMetaContextCaptureEnabled(data.ShardHeaderHandler) bool
	}); ok {
		if !candidate.SelectedMetaContextCaptureEnabled(header) {
			return nil
		}
	} else if !owner.SelectedMetaContextActive(header) {
		return nil
	}
	active := owner.SelectedMetaContextActive(header)
	hash, err := core.CalculateHash(sp.marshalizer, sp.hasher, header)
	if err != nil {
		if !active {
			return nil
		}
		return err
	}
	if !active {
		// Validation precedes the protected effect. Ordinary candidates
		// observe the header identity without adding a tracker-hash gate.
		predecessorHash = nil
	}
	preHash, err := sp.selectedMetaNotarizedHash(predecessor, predecessorHash)
	if err != nil {
		if !active {
			return nil
		}
		return err
	}
	err = owner.CaptureValidatedMetaContext(header, hash, preHash, predecessor.GetNonce())
	if !active {
		return nil
	}
	return err
}

// prepareSelectedMetaContext uses the same native fully-processed-prefix
// calculation as CommitBlock, before V3 account state is committed.
func (sp *shardProcessor) prepareSelectedMetaContext(header data.ShardHeaderHandler, hash []byte) error {
	owner := sp.selectedMetaRecorder(header)
	if owner == nil {
		return nil
	}
	pre, preHash, err := sp.blockTracker.GetLastCrossNotarizedHeader(core.MetachainShardId)
	if err != nil {
		return err
	}
	preHash, err = sp.selectedMetaNotarizedHash(pre, preHash)
	if err != nil {
		return err
	}
	processed, _, err := sp.getOrderedProcessedMetaBlocksFromHeader(header)
	if err != nil {
		return err
	}
	postHash, postNonce := preHash, pre.GetNonce()
	if len(processed) != 0 && processed[len(processed)-1].GetNonce() > postNonce {
		postNonce = processed[len(processed)-1].GetNonce()
		postHash, err = core.CalculateHash(sp.marshalizer, sp.hasher, processed[len(processed)-1])
		if err != nil {
			return err
		}
	}
	return owner.PrepareSelectedMetaContext(header, hash, preHash, pre.GetNonce(), postHash, postNonce)
}

func (sp *shardProcessor) completeSelectedMetaContext(header data.ShardHeaderHandler, hash []byte) error {
	owner := sp.selectedMetaRecorder(header)
	if owner == nil {
		return nil
	}
	post, postHash, err := sp.blockTracker.GetLastCrossNotarizedHeader(core.MetachainShardId)
	if err != nil {
		return err
	}
	postHash, err = sp.selectedMetaNotarizedHash(post, postHash)
	if err != nil {
		return err
	}
	return owner.CompleteSelectedMetaContext(header, hash, postHash, post.GetNonce())
}

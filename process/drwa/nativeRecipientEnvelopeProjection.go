package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
)

// recipientEnvelopeOrigin is derived only from a consuming block's committed
// metablock references. It deliberately has no confirmation-depth field.
type recipientEnvelopeOrigin struct {
	producer, epoch      uint32
	nonce, round         uint64
	metaHash, sourceHash []byte
	index                int
	count                uint32
}

// recipientEnvelopeProjectionForBlock builds B1 once in the executing block.
// The importer already owns this block's header; no caller-provided header or
// pool-presence hint can change the map after the first consumer.
func (f *FinalityImport) recipientEnvelopeProjectionForBlock() (map[string]recipientEnvelopeOrigin, error) {
	if f == nil {
		return nil, vm.DRWAConfigFault("recipient envelope projection owner")
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.recipientEnvelopeMapReady {
		return f.recipientEnvelopeMap, nil
	}
	if _, _, _, err := f.executingBlock(); err != nil {
		return nil, vm.DRWAContextChanged(err)
	}
	header, ok := f.header.(data.ShardHeaderHandler)
	if !ok || check.IfNil(header) {
		return nil, vm.DRWAConfigFault("recipient envelope block header")
	}
	projected, err := f.recipientEnvelopeProjection(header)
	if err != nil {
		return nil, err
	}
	f.recipientEnvelopeMap, f.recipientEnvelopeMapReady = projected, true
	return projected, nil
}

// recipientEnvelopeProjection is the B1 reader for a test-wired recipient.
// Source.Header is the native pool-or-storage by-hash reader. Its result is
// always re-encoded and checked against B's reference before any field is used.
// A missing referenced metablock is a node-local stop, never a PENDING input.
func (f *FinalityImport) recipientEnvelopeProjection(header data.ShardHeaderHandler) (map[string]recipientEnvelopeOrigin, error) {
	if f == nil || check.IfNil(header) || check.IfNil(f.args.Source) || check.IfNil(f.args.Marshaller) || check.IfNil(f.args.Hasher) ||
		header.GetShardID() != f.args.SelfShardID {
		return nil, vm.DRWAConfigFault("recipient envelope projection")
	}
	out := make(map[string]recipientEnvelopeOrigin)
	for _, metaHash := range header.GetMetaBlockHashes() {
		if len(metaHash) != f.args.Hasher.Size() {
			return nil, ErrFinalityImport
		}
		candidate, err := f.args.Source.Header(core.MetachainShardId, metaHash)
		if err != nil || check.IfNil(candidate) {
			return nil, vm.DRWALocalRecordFault("referenced metablock", err)
		}
		meta, ok := candidate.(*block.MetaBlockV3)
		if !ok {
			return nil, ErrFinalityImport
		}
		raw, err := f.args.Marshaller.Marshal(meta)
		if err != nil {
			return nil, vm.DRWALocalRecordFault("referenced metablock encoding", err)
		}
		if !bytes.Equal(f.args.Hasher.Compute(string(raw)), metaHash) {
			return nil, vm.DRWALocalRecordFault("referenced metablock hash", errors.New("hash mismatch"))
		}
		for _, shard := range meta.ShardInfo {
			if shard.ShardID == f.args.SelfShardID || shard.ShardID == core.MetachainShardId {
				continue
			}
			for index, descriptor := range shard.ShardMiniBlockHeaders {
				if descriptor.Type != block.SmartContractResultBlock || descriptor.SenderShardID != shard.ShardID ||
					descriptor.ReceiverShardID != f.args.SelfShardID {
					continue
				}
				if len(descriptor.Hash) != f.args.Hasher.Size() || len(shard.HeaderHash) != f.args.Hasher.Size() {
					return nil, ErrFinalityImport
				}
				key := string(descriptor.Hash)
				if _, duplicate := out[key]; duplicate {
					return nil, ErrFinalityImport
				}
				out[key] = recipientEnvelopeOrigin{producer: shard.ShardID, epoch: shard.Epoch,
					nonce: shard.Nonce, round: shard.Round, metaHash: bytes.Clone(metaHash),
					sourceHash: bytes.Clone(shard.HeaderHash), index: index, count: descriptor.TxCount}
			}
		}
	}
	return out, nil
}

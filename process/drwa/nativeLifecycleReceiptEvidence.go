package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
)

// NativeLifecycleReceiptEvidence supplies the complete committed native
// self-miniblock list in native receipt-hash order and the complete payloads
// of its one ReceiptBlock in transaction-hash order. No missing payload or
// empty storage holder constitutes evidence of absence.
type NativeLifecycleReceiptEvidence struct {
	Miniblocks      [][]byte
	ReceiptPayloads [][]byte
}

// ReadCanonicalNativeLifecycleReceipt verifies a native lifecycle receipt's
// exact membership via the execution result's native ReceiptsHash, not the
// account state root. The caller supplies an admitted canonical witness under
// the existing host's domain and byte bound. Only a complete proved list can
// establish not-found. This remains an experimental read-side contract.
func (h *ConvergenceHost) ReadCanonicalNativeLifecycleReceipt(original, evidence []byte, native NativeLifecycleReceiptEvidence) (*CanonicalLifecycleReceipt, error) {
	if h == nil || len(original) != h.args.Records.hasher.Size() {
		return nil, ErrSourceReceiptInvalid
	}
	w, err := h.witness(evidence)
	if err != nil {
		return nil, err
	}
	committed, consumer, _, err := h.args.Block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	w.Consumer = consumer
	remaining, err := canonicalWitnessRemaining(w, h.args.EvidenceBytes)
	if err != nil {
		return nil, err
	}
	if len(original) > remaining {
		return nil, ErrSourceReceiptInvalid
	}
	remaining -= len(original)
	for _, list := range [][][]byte{native.Miniblocks, native.ReceiptPayloads} {
		for _, raw := range list {
			if len(raw) == 0 || len(raw) > remaining {
				return nil, ErrSourceReceiptInvalid
			}
			remaining -= len(raw)
		}
	}
	clone := func(list [][]byte) [][]byte {
		out := make([][]byte, len(list))
		for i, raw := range list {
			out[i] = bytes.Clone(raw)
		}
		return out
	}
	native = NativeLifecycleReceiptEvidence{Miniblocks: clone(native.Miniblocks), ReceiptPayloads: clone(native.ReceiptPayloads)}
	original = bytes.Clone(original)
	origin := h.args.Records.hasher.Compute(string(w.Account.ExecutedHeader))
	if h.cache != nil {
		h.cache.nodes = make(map[string][]byte)
	}
	proj, err := h.args.Reader.readContext(committed, core.MetachainShardId, core.MetachainShardId, origin, w, h.args.EvidenceBytes)
	if err != nil {
		return nil, err
	}
	if _, err = h.args.Reader.accounts.executionRootOf(core.MetachainShardId, proj.carryingHeader, proj.executedHeader, origin); err != nil {
		return nil, err
	}
	meta, ok := proj.carryingHeader.(*block.MetaBlockV3)
	if !ok || meta == nil {
		return nil, ErrSourceReceiptInvalid
	}
	var receiptsHash []byte
	matches := 0
	for _, result := range meta.ExecutionResults {
		if result != nil && result.ExecutionResult != nil && result.ExecutionResult.BaseExecutionResult != nil && bytes.Equal(result.GetHeaderHash(), origin) {
			matches++
			receiptsHash = result.GetReceiptsHash()
		}
	}
	if matches != 1 {
		return nil, ErrSourceReceiptInvalid
	}
	coords := receiptCoordinatesOf(proj.executedHeader)
	r, err := verifyLifecycleReceiptList(h.args.Records, coords, original, receiptsHash, native)
	if err != nil {
		return nil, err
	}
	return &CanonicalLifecycleReceipt{record: r, origin: bytes.Clone(origin), asOf: coords, marshaller: h.args.Records.marshaller, hasher: h.args.Records.hasher}, nil
}

func verifyLifecycleReceiptList(codec *registrationRecords, coords SourceReceiptCoordinates, original, receiptsHash []byte, native NativeLifecycleReceiptEvidence) (*NativeLifecycleReceipt, error) {
	var miniblockHashes [][]byte
	var receiptHashes [][]byte
	seenMiniblocks := map[string]bool{}
	seenReceiptBlock := false
	for _, raw := range native.Miniblocks {
		mb := &block.MiniBlock{}
		if codec.marshaller.Unmarshal(mb, raw) != nil || mb.SenderShardID != coords.Shard || mb.ReceiverShardID != coords.Shard {
			return nil, ErrSourceReceiptInvalid
		}
		canonical, err := codec.marshaller.Marshal(mb)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrSourceReceiptInvalid
		}
		hash := bytes.Clone(codec.hasher.Compute(string(raw)))
		if seenMiniblocks[string(hash)] {
			return nil, ErrSourceReceiptInvalid
		}
		seenMiniblocks[string(hash)] = true
		miniblockHashes = append(miniblockHashes, hash)
		if mb.Type == block.ReceiptBlock {
			if seenReceiptBlock || len(mb.TxHashes) == 0 {
				return nil, ErrSourceReceiptInvalid
			}
			seenReceiptBlock = true
			receiptHashes = mb.TxHashes
		}
	}
	hash, err := core.CalculateHash(codec.marshaller, codec.hasher, &batch.Batch{Data: miniblockHashes})
	if err != nil || !bytes.Equal(hash, receiptsHash) || len(receiptHashes) != len(native.ReceiptPayloads) {
		return nil, ErrSourceReceiptInvalid
	}
	seenOriginals := map[string]bool{}
	var found *NativeLifecycleReceipt
	for i, raw := range native.ReceiptPayloads {
		if !bytes.Equal(codec.hasher.Compute(string(raw)), receiptHashes[i]) {
			return nil, ErrSourceReceiptInvalid
		}
		r, err := decodeNativeLifecycleReceiptEnvelope(codec, raw)
		if err != nil || r.Coordinates != coords || seenOriginals[string(r.OriginalHash)] {
			return nil, ErrSourceReceiptInvalid
		}
		seenOriginals[string(r.OriginalHash)] = true
		if bytes.Equal(r.OriginalHash, original) {
			found = r
		}
	}
	if found == nil {
		return nil, ErrSourceReceiptNotFound
	}
	return found, nil
}

package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
)

// LoadNativeLifecycleReceiptEvidence reads the V3-native ReceiptsUnit
// directly, keeping holder/payload storage failure distinct from a proved
// absence. The caller must still authenticate the receipt hash and epoch
// with ReadCanonicalNativeLifecycleReceipt. The epoch is a storage location,
// not a provenance assertion.
func LoadNativeLifecycleReceiptEvidence(store dataRetriever.StorageService, m marshal.Marshalizer, h hashing.Hasher,
	epoch uint32, receiptsHash []byte, maxBytes int) (NativeLifecycleReceiptEvidence, error) {
	fail := NativeLifecycleReceiptEvidence{}
	if check.IfNil(store) || check.IfNil(m) || check.IfNil(h) || h.Size() <= 0 || len(receiptsHash) != h.Size() || maxBytes <= 0 {
		return fail, ErrSourceReceiptInvalid
	}
	emptyHash, err := core.CalculateHash(m, h, &batch.Batch{})
	if err != nil {
		return fail, err
	}
	if bytes.Equal(receiptsHash, emptyHash) {
		return fail, nil
	}
	storer, err := store.GetStorer(dataRetriever.ReceiptsUnit)
	if err != nil {
		return fail, err
	}
	if check.IfNil(storer) {
		return fail, ErrSourceReceiptInvalid
	}
	raw, err := storer.GetFromEpoch(receiptsHash, epoch)
	if err != nil {
		return fail, err
	}
	if len(raw) == 0 || len(raw) > maxBytes {
		return fail, ErrSourceReceiptInvalid
	}
	holder := &batch.Batch{}
	if m.Unmarshal(holder, raw) != nil || len(holder.Data) == 0 {
		return fail, ErrSourceReceiptInvalid
	}
	canonical, err := m.Marshal(holder)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fail, ErrSourceReceiptInvalid
	}
	remaining := maxBytes - len(raw)
	hashes := make([][]byte, 0, len(holder.Data))
	var payloadHashes [][]byte
	seenReceipt := false
	for _, data := range holder.Data {
		if len(data) == 0 {
			return fail, ErrSourceReceiptInvalid
		}
		mb := &block.MiniBlock{}
		if m.Unmarshal(mb, data) != nil {
			return fail, ErrSourceReceiptInvalid
		}
		hashes = append(hashes, bytes.Clone(h.Compute(string(data))))
		if mb.Type == block.ReceiptBlock {
			if seenReceipt || len(mb.TxHashes) == 0 {
				return fail, ErrSourceReceiptInvalid
			}
			seenReceipt = true
			payloadHashes = mb.TxHashes
		}
	}
	actual, err := core.CalculateHash(m, h, &batch.Batch{Data: hashes})
	if err != nil || !bytes.Equal(actual, receiptsHash) {
		return fail, ErrSourceReceiptInvalid
	}
	out := NativeLifecycleReceiptEvidence{Miniblocks: holder.Data}
	for _, hash := range payloadHashes {
		if remaining <= 0 || len(hash) != h.Size() {
			return fail, ErrSourceReceiptInvalid
		}
		data, err := storer.GetFromEpoch(hash, epoch)
		if err != nil {
			return fail, err
		}
		if len(data) == 0 || len(data) > remaining || !bytes.Equal(h.Compute(string(data)), hash) {
			return fail, ErrSourceReceiptInvalid
		}
		remaining -= len(data)
		out.ReceiptPayloads = append(out.ReceiptPayloads, bytes.Clone(data))
	}
	return out, nil
}

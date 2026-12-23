package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
)

// nativeReceiptDurableForwarder retains the protected payload before it can
// become a ReceiptBlock member. The ordinary postprocessor's later storage
// call does not propagate a storage failure to its caller.
type nativeReceiptDurableForwarder struct {
	forward drwa.NativeReceiptForwarder
	store   dataRetriever.StorageService
	codec   marshal.Marshalizer
	hasher  hashing.Hasher
}

func (f *nativeReceiptDurableForwarder) IsInterfaceNil() bool { return f == nil }

func (f *nativeReceiptDurableForwarder) AddIntermediateTransactions(txs []data.TransactionHandler, key []byte) error {
	if f == nil || len(txs) != 1 || check.IfNil(txs[0]) {
		return drwa.ErrSourceReceiptInvalid
	}
	entry, ok := txs[0].(*receipt.Receipt)
	if !ok || entry == nil || entry.Value == nil || entry.Value.Sign() != 0 ||
		len(entry.TxHash) != f.hasher.Size() || !bytes.Equal(key, entry.TxHash) {
		return drwa.ErrSourceReceiptInvalid
	}
	raw, err := f.codec.Marshal(entry)
	if err != nil {
		return vm.DRWAKeepClass(err, drwa.ErrSourceReceiptInvalid)
	}
	if len(raw) == 0 {
		return drwa.ErrSourceReceiptInvalid
	}
	hash := f.hasher.Compute(string(raw))
	if len(hash) != f.hasher.Size() {
		return drwa.ErrSourceReceiptInvalid
	}
	if err = f.store.Put(dataRetriever.ReceiptsUnit, hash, raw); err != nil {
		return vm.DRWALocalRecordFault("protected native receipt payload", drwa.ErrSourceReceiptInvalid, err)
	}
	return f.forward.AddIntermediateTransactions(txs, key)
}

// Explicit synthetic inputs only. No production funding amount, byte bound
// or allocation is supplied by default. The allocation owner must reserve
// at the original source debit and share native block rollback/retention.
type drwaNativeReceiptJournalInputs struct {
	allocation drwa.NativeReceiptAllocation
	maxBytes   int
}

// prepareDRWANativeReceiptJournal extends the V3 metachain's existing
// postprocess container only when the separate allocation is supplied. The
// V3 base processor caches the intermediate txs and commits the native
// ReceiptsHash holder. The protected adapter propagates payload-storage
// errors before publication; the ordinary processor's best-effort storage
// call remains unchanged. The legacy receipt storage route is not selected.
func prepareDRWANativeReceiptJournal(inputs *drwaNativeReceiptJournalInputs, h hashing.Hasher, m marshal.Marshalizer,
	shards sharding.Coordinator, store dataRetriever.StorageService, fees process.FeeHandler,
	container process.IntermediateProcessorContainer) (*drwa.NativeLifecycleReceiptForwarder, error) {
	if inputs == nil {
		return nil, nil
	}
	if check.IfNil(inputs.allocation) || inputs.maxBytes <= 0 || check.IfNil(container) {
		return nil, drwa.ErrSourceReceiptInvalid
	}
	processor, err := postprocess.NewOneMiniBlockPostProcessor(h, m, shards, store, block.ReceiptBlock, dataRetriever.ReceiptsUnit, fees)
	if err != nil {
		return nil, err
	}
	durable := &nativeReceiptDurableForwarder{forward: processor, store: store, codec: m, hasher: h}
	journal, err := drwa.NewNativeLifecycleReceiptForwarder(m, h, inputs.maxBytes, inputs.allocation, durable)
	if err != nil {
		return nil, err
	}
	if err = container.Add(block.ReceiptBlock, processor); err != nil {
		return nil, err
	}
	return journal, nil
}

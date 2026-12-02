package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
)

// Explicit synthetic inputs only. No production funding amount, byte bound
// or allocation is supplied by default. The allocation owner must reserve
// at the original source debit and share native block rollback/retention.
type drwaNativeReceiptJournalInputs struct {
	allocation drwa.NativeReceiptAllocation
	maxBytes   int
}

// prepareDRWANativeReceiptJournal extends the V3 metachain's existing
// postprocess container only when the separate allocation is supplied. The
// V3 base processor already caches all intermediate txs, commits the native
// ReceiptsHash holder and propagates payload-storage errors before publishing
// the execution result. The legacy receipt storage route is not selected.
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
	journal, err := drwa.NewNativeLifecycleReceiptForwarder(m, h, inputs.maxBytes, inputs.allocation, processor)
	if err != nil {
		return nil, err
	}
	if err = container.Add(block.ReceiptBlock, processor); err != nil {
		return nil, err
	}
	return journal, nil
}

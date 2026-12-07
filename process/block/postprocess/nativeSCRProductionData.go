package postprocess

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
)

// CurrentNativeSCRProductionData is a detached snapshot of one SCR actually
// present in the native postprocessor's current workset. This is provisional
// output DATA, not evidence of receiving execution or a public execution
// status, canonical membership, settlement, refund or source completion.
type CurrentNativeSCRProductionData struct {
	ResultHash                                []byte
	ProducerShard, SenderShard, ReceiverShard uint32
	Result                                    *smartContractResult.SmartContractResult
}

// ReadCurrentNativeSCRProductionData reads only the existing current workset.
// No historical lookup, persistence, emission, result or authority is created.
// The caller owns any subsequent identification of the native execution basis.
func (irp *intermediateResultsProcessor) ReadCurrentNativeSCRProductionData(hash []byte, maxBytes int) (CurrentNativeSCRProductionData, error) {
	fail := CurrentNativeSCRProductionData{}
	if irp == nil || irp.blockType != block.SmartContractResultBlock || len(hash) != irp.hasher.Size() ||
		len(hash) == 0 || len(hash) >= maxBytes {
		return fail, process.ErrMissingTransaction
	}
	hash = bytes.Clone(hash)
	irp.mutInterResultsForBlock.Lock()
	defer irp.mutInterResultsForBlock.Unlock()

	item := irp.interResultsForBlock[string(hash)]
	if item == nil || item.txShardInfo == nil || check.IfNil(item.tx) {
		return fail, process.ErrMissingTransaction
	}
	scr, ok := item.tx.(*smartContractResult.SmartContractResult)
	if !ok {
		return fail, process.ErrMissingTransaction
	}
	raw, err := irp.marshalizer.Marshal(scr)
	if err != nil {
		return fail, err
	}
	if len(raw) == 0 || len(raw) > maxBytes-len(hash) || !bytes.Equal(irp.hasher.Compute(string(raw)), hash) {
		return fail, process.ErrMarshalWithoutSuccess
	}
	detached := &smartContractResult.SmartContractResult{}
	if err = irp.marshalizer.Unmarshal(detached, raw); err != nil {
		return fail, err
	}
	return CurrentNativeSCRProductionData{ResultHash: hash, ProducerShard: irp.shardCoordinator.SelfId(),
		SenderShard: item.senderShardID, ReceiverShard: item.receiverShardID, Result: detached}, nil
}

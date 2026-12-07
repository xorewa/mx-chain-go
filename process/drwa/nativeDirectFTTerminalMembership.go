package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/sharding"
)

// recipientNativeDirectFTTerminal is exact native destination result
// membership in the source's active consuming block. It is produced only
// by the existing finality importer, not by caller proof bytes or a
// recognized result name. Membership alone is not an accepted source
// effect, actual continuation resource, or source completion.
type recipientNativeDirectFTTerminal struct {
	owner       *FinalityImport
	member      *recipientNativeMember
	result      *smartContractResult.SmartContractResult
	destination SourceReceiptCoordinates
}

// readRecipientNativeDirectFTTerminal reuses the same bounded S/H/M/B
// reader as the actual incoming native original. It differs only in the
// already existing native SmartContractResultBlock and unsigned pool.
// No network request, topic, proof construction, or new store is used.
func (f *FinalityImport) readRecipientNativeDirectFTTerminal(coordinator sharding.Coordinator,
	producer uint32, resultHash []byte) (*recipientNativeDirectFTTerminal, error) {
	if f == nil || check.IfNil(coordinator) {
		return nil, ErrFinalityImport
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	member, err := f.readRecipientNativeMemberLocked(coordinator, producer, resultHash, block.SmartContractResultBlock)
	if err != nil {
		return nil, err
	}
	result := &smartContractResult.SmartContractResult{}
	if err = f.args.Marshaller.Unmarshal(result, member.memberRaw); err != nil || result.CheckIntegrity() != nil ||
		coordinator.ComputeId(result.SndAddr) != member.producer || coordinator.ComputeId(result.RcvAddr) != member.consumer {
		return nil, ErrFinalityImport
	}
	name, _, _ := bytes.Cut(result.Data, []byte{'@'})
	if !directFTTerminalKind(string(name)) {
		return nil, ErrFinalityImport
	}
	return &recipientNativeDirectFTTerminal{owner: f, member: member, result: result,
		destination: receiptCoordinatesOf(member.projection.executedHeader)}, nil
}

// currentNativeDirectFTTerminal verifies the exact same active source
// execution boundary before any source application. Neither a result hash
// alone nor historical membership in another consuming B is sufficient.
func (f *FinalityImport) currentNativeDirectFTTerminal(terminal *recipientNativeDirectFTTerminal,
	current SourceReceiptCoordinates) error {
	if f == nil || terminal == nil || terminal.owner != f || terminal.member == nil ||
		terminal.member.projection == nil || terminal.result == nil {
		return ErrFinalityImport
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	member := terminal.member
	bHash, _, _, err := f.executingBlock()
	if err != nil || !bytes.Equal(bHash, member.consumerHash) ||
		member.consumer != f.args.SelfShardID || current != receiptCoordinatesOf(member.projection.consumerHeader) ||
		terminal.destination != receiptCoordinatesOf(member.projection.executedHeader) ||
		terminal.destination.Shard != member.producer || current.Shard != member.consumer {
		return ErrFinalityImport
	}
	return nil
}

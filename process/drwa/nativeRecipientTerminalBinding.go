package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
)

// recipientTerminalFacts must come from the source's retained effect and
// receipt, after the existing terminal-kind candidate check. This structure
// is a binding input, not a result or a return-carrier constructor.
type recipientTerminalFacts struct {
	source, destination, envelopeHash, originalHash []byte
	destinationShard                                uint32
}

// bindRecipientTerminalFacts checks the P5 source binding. An SCR that
// disagrees with the retained facts takes its exact ordinary (false, nil)
// path. The caller must first authenticate the retained source effect; an
// absent or malformed owner fact is a node-local stop, not a forged result.
func bindRecipientTerminalFacts(scr *smartContractResult.SmartContractResult, facts recipientTerminalFacts,
	shards sharding.Coordinator, hashSize int) (bool, error) {
	if check.IfNil(shards) || hashSize <= 0 || len(facts.source) != len(core.SystemAccountAddress) ||
		len(facts.destination) != len(core.SystemAccountAddress) || len(facts.envelopeHash) != hashSize ||
		len(facts.originalHash) != hashSize || core.IsSmartContractAddress(facts.source) ||
		core.IsSystemAccountAddress(facts.source) || shards.ComputeId(facts.source) != shards.SelfId() ||
		core.IsSmartContractAddress(facts.destination) ||
		core.IsSystemAccountAddress(facts.destination) || shards.ComputeId(facts.destination) != facts.destinationShard ||
		facts.destinationShard == shards.SelfId() {
		return false, vm.DRWALocalRecordFault("recipient terminal source facts", errRecipientPendingRecord)
	}
	if scr == nil || !bytes.Equal(scr.SndAddr, facts.destination) || !bytes.Equal(scr.RcvAddr, facts.source) ||
		shards.ComputeId(scr.SndAddr) != facts.destinationShard || len(scr.RelayerAddr) != 0 ||
		!bytes.Equal(scr.PrevTxHash, facts.envelopeHash) || !bytes.Equal(scr.OriginalTxHash, facts.originalHash) ||
		scr.Value == nil || scr.Value.Sign() != 0 || scr.CallType != vmdata.DirectCall {
		return false, nil
	}
	return true, nil
}

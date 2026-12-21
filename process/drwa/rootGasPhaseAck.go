package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootGasPhaseAckOutcome consumes only gas of the phase's original callback.
// Canonical proof still comes from the installed final-item reader; the
// callback's own success byte is never an ACK.
type RootGasPhaseAckOutcome struct {
	gas      *RootGasPhaseOwner
	credit   *RootNativeAckCredit
	evidence RootAckEvidenceSource
}

func NewRootGasPhaseAckOutcome(gas *RootGasPhaseOwner, credit *RootNativeAckCredit,
	evidence RootAckEvidenceSource) (*RootGasPhaseAckOutcome, error) {
	if gas == nil || credit == nil || gas.writer == nil || credit.writer != gas.writer ||
		evidence == nil || evidence.IsInterfaceNil() {
		return nil, ErrRootEffectivity
	}
	source, ok := gas.writer.source.(*RootCanonicalAckSource)
	if !ok || source.credits != credit {
		return nil, ErrRootEffectivity
	}
	return &RootGasPhaseAckOutcome{gas: gas, credit: credit, evidence: evidence}, nil
}

func (o *RootGasPhaseAckOutcome) IsInterfaceNil() bool { return o == nil }
func (o *RootGasPhaseAckOutcome) GasOwner() *RootGasPhaseOwner {
	if o == nil {
		return nil
	}
	return o.gas
}

func InstallRootGasPhaseAckOutcome(classification *MetaClassification, outcome *RootGasPhaseAckOutcome) error {
	if classification == nil || outcome == nil || outcome.gas == nil || outcome.gas.retry == nil || outcome.credit == nil ||
		len(classification.stores) == 0 ||
		classification.stores[0] != outcome.gas.writer.codec.state.accounts {
		return ErrInvalidRegistryRegistration
	}
	return classification.SetCarrierOutcome(RootNativeReplicaFunctionName, outcome.Outcome)
}

func (o *RootGasPhaseAckOutcome) Outcome(input *vmcommon.ContractCallInput) (uint64, error) {
	if o == nil || o.gas == nil || o.credit == nil || input == nil ||
		input.Function != RegistryAcknowledgmentFunctionName || input.CallType != vmData.AsynchronousCallBack ||
		input.CallValue == nil || input.CallValue.Sign() != 0 || len(input.ESDTTransfers) != 0 ||
		!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		len(input.Arguments) != 4 || !bytes.Equal(input.Arguments[1], []byte(RootNativeReplicaFunctionName)) ||
		len(input.Arguments[3]) != 1 || len(input.CurrentTxHash) != common.HashSize ||
		len(input.OriginalTxHash) != common.HashSize || len(input.RelayerAddr) != 0 ||
		len(input.CallerAddr) != len(core.ESDTSCAddress) {
		return 0, ErrRootEffectivity
	}
	b, err := o.gas.writer.selected()
	if err != nil || !bytes.Equal(input.Arguments[2], b.selected.TransitionID) {
		return 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	phase := RootFencePhase(input.Arguments[3][0])
	if phase < RootFenceDisseminating || phase > RootFenceClearConvergence {
		return 0, ErrRootEffectivity
	}
	shard := uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= uint32(len(b.selected.Shards)) || b.selected.Shards[shard] != shard ||
		!bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return 0, ErrRootEffectivity
	}
	route := binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)
	if input.AsyncArguments == nil || !bytes.Equal(input.AsyncArguments.CallID, b.selected.TransitionID) ||
		!bytes.Equal(input.AsyncArguments.CallerCallID, route) {
		return 0, ErrRootEffectivity
	}
	index := uint8(phase - RootFenceDisseminating)
	retained, err := o.gas.Read(b.selected)
	if err != nil || retained.Paid <= index {
		return 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if !bytes.Equal(retained.Originals[index], input.OriginalTxHash) ||
		!bytes.Equal(retained.Payers[index], input.OriginalCallerAddr) {
		if o.gas.retry == nil || len(input.OriginalCallerAddr) != len(core.ESDTSCAddress) ||
			o.gas.retry.VerifyPaidRootRetry(rootSelectedCopy(b.selected), phase, shard,
				bytes.Clone(input.OriginalTxHash), bytes.Clone(input.OriginalCallerAddr)) != nil {
			return 0, ErrRootEffectivity
		}
	}
	price := retained.Phases[index]
	success := len(input.Arguments[0]) == 1 && input.Arguments[0][0] == byte(vmcommon.Ok)
	outcomeGas := price.Refund
	if success {
		outcomeGas = price.Success
	}
	charged, err := core.SafeAddUint64(outcomeGas, price.Completion)
	if err != nil {
		return 0, ErrCarrierFunding
	}
	if input.GasProvided < charged {
		return 0, ErrCarrierUnderfunded
	}
	if !success {
		// A rejected destination never creates an ACK. The selected exact
		// retry operation must pay for its own later attempt.
		return charged, nil
	}
	proof, err := o.evidence.RootAckEvidence(b.selected, phase, shard)
	if err != nil {
		return 0, errors.Join(ErrRootEffectivity, err)
	}
	if err = o.credit.Credit(phase, shard, proof.Ack, proof.Marker, proof.State...); err != nil {
		return 0, errors.Join(ErrRootEffectivity, err)
	}
	return charged, nil
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EmergencyReplicaProof supplies the proof only after the exact shard head
// has become canonical under that shard's FinalityImport. The origin still
// verifies it through ConvergenceHost before applying the ACK and refund.
type EmergencyReplicaProof interface {
	FinalEmergencyReplicaProof(subject EmergencyHeadSubject, version uint64, shard uint32) (evidence []byte, available bool, err error)
	IsInterfaceNil() bool
}

// EmergencyOutcome is the protected metachain callback reader. It is
// registered through the existing classification outcome slot only when the
// payer, proof source and class/head selections are installed.
type EmergencyOutcome struct {
	replication *emergencyReplication
	proof       EmergencyReplicaProof
	work        EmergencyIngressWork
}

func NewEmergencyOutcome(replication *emergencyReplication, proof EmergencyReplicaProof, work EmergencyIngressWork) (*EmergencyOutcome, error) {
	if replication == nil || replication.owner == nil || replication.owner.history != replication ||
		replication.funding == nil || check.IfNil(replication.funding.args.Prices) ||
		replication.reader == nil || check.IfNil(proof) || work.Base == 0 || work.PerByte == 0 ||
		work.MaxInput <= 0 || work.MaxEvidence <= 0 {
		return nil, ErrEmergencyHead
	}
	price, err := replication.funding.args.Prices.CarrierPrice(emergencyHeadCarrierClass)
	if err != nil || uint64(work.MaxInput) > math.MaxUint64-uint64(work.MaxEvidence) {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	maximumBytes := uint64(work.MaxInput) + uint64(work.MaxEvidence)
	if maximumBytes > (math.MaxUint64-work.Base)/work.PerByte ||
		work.Base+maximumBytes*work.PerByte > price.Completion {
		return nil, ErrEmergencyHead
	}
	return &EmergencyOutcome{replication: replication, proof: proof, work: work}, nil
}

func (o *EmergencyOutcome) IsInterfaceNil() bool { return o == nil }

func (o *EmergencyOutcome) Outcome(input *vmcommon.ContractCallInput) (uint64, error) {
	if o == nil || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != RegistryAcknowledgmentFunctionName || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 || len(input.Arguments) != 5 ||
		!bytes.Equal(input.Arguments[0], []byte{byte(vmcommon.Ok)}) ||
		!bytes.Equal(input.Arguments[1], []byte(emergencyHeadCarrierFunction)) ||
		len(input.Arguments[3]) != 8 || len(input.Arguments[4]) != o.replication.owner.codec.hasher.Size() ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) {
		return 0, ErrEmergencyHead
	}
	inputBytes := len(input.Function) + len(input.CallerAddr) + len(input.RecipientAddr) + len(input.OriginalTxHash)
	for _, argument := range input.Arguments {
		if inputBytes > o.work.MaxInput || len(argument) > o.work.MaxInput-inputBytes {
			return 0, ErrEmergencyHead
		}
		inputBytes += len(argument)
	}
	shard := uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= o.replication.owner.args.Coordinator.NumberOfShards() ||
		!bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return 0, ErrEmergencyHead
	}
	token := bytes.Clone(input.Arguments[2])
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	version := binary.BigEndian.Uint64(input.Arguments[3])
	leg, _, _, err := o.replication.historicalLeg(s, version)
	if err != nil || !bytes.Equal(leg.effect, input.Arguments[4]) {
		return 0, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	custody, err := o.replication.funding.ReadEmergencyReserve(leg.effect)
	if err != nil || custody == nil || custody.Version != version || !bytes.Equal(custody.Token, token) ||
		custody.GasPrice != input.GasPrice || !bytes.Equal(custody.OriginalHash, input.OriginalTxHash) ||
		input.GasProvided > custody.LegGas {
		return 0, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	evidence, available, err := o.proof.FinalEmergencyReplicaProof(s, version, shard)
	if err != nil {
		return 0, err
	}
	if !available {
		return 0, ErrEmergencyProofPending
	}
	if len(evidence) == 0 || len(evidence) > o.work.MaxEvidence {
		return 0, ErrEmergencyHead
	}
	measuredBytes, err := core.SafeAddUint64(uint64(inputBytes), uint64(len(evidence)))
	if err != nil || measuredBytes > (^uint64(0)-o.work.Base)/o.work.PerByte {
		return 0, ErrCarrierUnderfunded
	}
	measured := o.work.Base + measuredBytes*o.work.PerByte
	price, err := o.replication.funding.Read(emergencyHeadCarrierClass, leg.effect)
	if err != nil || price == nil {
		return 0, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if measured > price.Price.Completion || measured > input.GasProvided {
		return 0, ErrCarrierUnderfunded
	}
	result, err := o.replication.acknowledgeVersion(s, version, shard, evidence, input.GasProvided)
	if err != nil {
		return 0, errors.Join(ErrEmergencyHead, err)
	}
	return result.Completion, nil
}

// ErrEmergencyProofPending may be returned by a selected proof source before
// the final head is available. The native SCR preprocessor retains the whole
// callback and its gas until a proved final shard item can be supplied.
var ErrEmergencyProofPending = errors.New("DRWA emergency final proof pending")

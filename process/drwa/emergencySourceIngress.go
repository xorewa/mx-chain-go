package drwa

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EmergencyStageFunctionName is an experimental direct native operation.
// There is no production registration of it until its selection is installed.
const EmergencyStageFunctionName = "DRWAStageEmergencyHeadExperimental"

// EmergencySourceIngress admits an original paid by the selected payer. The
// caller and gas identity are taken from the actual native input, while the
// existing emergency policy authenticates its authority and head transition.
// SourceWork is a selected upper bound on measured pre-stage work, not a gas
// balance retained by this ingress.
type EmergencySourceIngress struct {
	replication *emergencyReplication
	payer       []byte
	work        EmergencyIngressWork
	price       CarrierPrice
}

func NewEmergencySourceIngress(replication *emergencyReplication, payer []byte, work EmergencyIngressWork) (*EmergencySourceIngress, error) {
	if replication == nil || replication.owner == nil || replication.owner.history != replication ||
		replication.funding == nil || check.IfNil(replication.funding.args.Prices) || replication.owner.importer == nil ||
		replication.owner.args.Coordinator.SelfId() != core.MetachainShardId ||
		len(payer) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(payer) ||
		work.Base == 0 || work.PerByte == 0 || work.MaxInput <= 0 {
		return nil, ErrEmergencyHead
	}
	price, err := replication.funding.args.Prices.CarrierPrice(emergencyHeadCarrierClass)
	if err != nil || uint64(work.MaxInput) > math.MaxUint64/work.PerByte ||
		uint64(work.MaxInput) > (math.MaxUint64-work.Base)/work.PerByte ||
		work.Base+uint64(work.MaxInput)*work.PerByte > price.Source ||
		price.Destination == 0 || price.Completion == 0 {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return &EmergencySourceIngress{replication: replication, payer: bytes.Clone(payer), work: work, price: price}, nil
}

func (g *EmergencySourceIngress) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if g == nil || input == nil || input.Function != EmergencyStageFunctionName ||
		input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.CallerAddr, g.payer) || !bytes.Equal(input.OriginalCallerAddr, g.payer) ||
		len(input.RelayerAddr) != 0 || len(input.Arguments) != 7 ||
		len(input.CurrentTxHash) != g.replication.owner.codec.hasher.Size() || input.GasPrice == 0 {
		return nil, 0, ErrEmergencyHead
	}
	// A new schedule must be installed and checked as a new source profile.
	// Already accepted effects continue under CarrierFunding's retained price.
	active, err := g.replication.funding.args.Prices.CarrierPrice(emergencyHeadCarrierClass)
	if err != nil || active != g.price {
		return nil, 0, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	inputBytes := len(input.CallerAddr) + len(input.RecipientAddr) + len(input.CurrentTxHash)
	for _, arg := range input.Arguments {
		if len(arg) > g.work.MaxInput-inputBytes {
			return nil, 0, ErrEmergencyHead
		}
		inputBytes += len(arg)
	}
	args := input.Arguments
	if len(args[0]) == 0 || len(args[1]) == 0 || len(args[2]) != 8 || len(args[6]) != 8 ||
		uint64(inputBytes) > (math.MaxUint64-g.work.Base)/g.work.PerByte {
		return nil, 0, ErrEmergencyHead
	}
	measured := g.work.Base + uint64(inputBytes)*g.work.PerByte
	if measured > available {
		return nil, 0, ErrCarrierUnderfunded
	}
	p := EmergencyHeadProposal{EmergencyHeadSubject: EmergencyHeadSubject{Token: bytes.Clone(args[0]),
		Scope: EmergencyTokenScope, Subject: bytes.Clone(args[0])}, Operation: string(args[1]),
		PreviousVersion: binary.BigEndian.Uint64(args[2]), PreviousID: bytes.Clone(args[3]),
		AuthorityVersion: bytes.Clone(args[4]), Authorization: bytes.Clone(args[5]), Mask: binary.BigEndian.Uint64(args[6])}
	identity := EmergencyFundingIdentity{Payer: bytes.Clone(input.CallerAddr),
		OriginalHash: bytes.Clone(input.CurrentTxHash), GasPrice: input.GasPrice}
	out, err := g.replication.stageTokenPrepaid(identity, p, available, measured)
	if err != nil {
		return nil, 0, err
	}
	return out, out.GasRemaining, nil
}

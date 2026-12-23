package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EmergencyIngressWork is a selected deterministic charge for the bytes the
// protected destination checks before StageReplica. Values are supplied by
// an installed profile; the code has no default tariff.
type EmergencyIngressWork struct {
	Base, PerByte uint64
	MaxInput      int
	MaxEvidence   int
}

// EmergencyHeadFunction is the protected destination of a prepaid native
// carrier. It is registered only with an admitted proof source and tariff.
// The finality gate in the native SCR preprocessor keeps early carriers and
// their gas in the upstream miniblock until the source head can be proved.
type EmergencyHeadFunction struct {
	owner *EmergencyHeadOwner
	proof EmergencySourceProof
	work  EmergencyIngressWork
}

func NewEmergencyHeadFunction(owner *EmergencyHeadOwner, proof EmergencySourceProof, work EmergencyIngressWork) (*EmergencyHeadFunction, error) {
	if owner == nil || owner.importer == nil || owner.args.Coordinator.SelfId() == core.MetachainShardId ||
		check.IfNil(owner.args.ReplicaAuthority) || check.IfNil(proof) || work.MaxInput <= 0 || work.MaxEvidence <= 0 ||
		work.Base == 0 || work.PerByte == 0 {
		return nil, ErrEmergencyHead
	}
	return &EmergencyHeadFunction{owner: owner, proof: proof, work: work}, nil
}

func (f *EmergencyHeadFunction) SetNewGasConfig(*vmcommon.GasCost) {}
func (f *EmergencyHeadFunction) IsActive() bool                    { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (f *EmergencyHeadFunction) IsDRWANativeCarrier() bool { return true }
func (f *EmergencyHeadFunction) IsInterfaceNil() bool      { return f == nil }

func (f *EmergencyHeadFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if f == nil || input == nil || input.Function != emergencyHeadCarrierFunction ||
		input.CallType != vmData.AsynchronousCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(f.owner.args.Coordinator.SelfId())) ||
		len(input.Arguments) != 2 || len(input.Arguments[0]) > f.work.MaxInput ||
		len(input.OriginalTxHash) != f.owner.codec.hasher.Size() || input.GasPrice == 0 {
		return nil, ErrEmergencyHead
	}
	if len(input.Arguments[1]) > f.work.MaxInput-len(input.Arguments[0]) {
		return nil, ErrEmergencyHead
	}
	fields, err := f.owner.codec.unframe(input.Arguments[0], 4)
	if err != nil {
		return nil, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	if len(fields[2]) != 8 || len(input.Arguments[1]) != 8 {
		return nil, ErrEmergencyHead
	}
	head, err := f.owner.decodeHead(fields[0])
	if err != nil {
		return nil, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(err, err))
	}
	version := binary.BigEndian.Uint64(fields[2])
	evidence, available, err := f.proof.FinalEmergencyHeadProof(head, string(fields[1]), version, fields[3])
	if err != nil {
		return nil, vm.DRWAKeepClass(err, err)
	}
	if !available || len(evidence) == 0 || len(evidence) > f.work.MaxEvidence {
		return nil, vm.DRWAConfigFault("invariant: ProcessBuiltinFunction", ErrEmergencyHead)
	}
	bytesChecked, err := core.SafeAddUint64(uint64(len(input.Arguments[0])), uint64(len(input.Arguments[1])))
	if err != nil {
		return nil, ErrCarrierUnderfunded
	}
	bytesChecked, err = core.SafeAddUint64(bytesChecked, uint64(len(evidence)))
	if err != nil {
		return nil, ErrCarrierUnderfunded
	}
	if bytesChecked > (^uint64(0)-f.work.Base)/f.work.PerByte {
		return nil, ErrCarrierUnderfunded
	}
	used := f.work.Base + bytesChecked*f.work.PerByte
	remaining, err := f.owner.stageCarrier(input.Arguments[0], input.Arguments[1], evidence, input.GasProvided, used)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, err)
	}
	effect := f.owner.codec.hasher.Compute(string(input.Arguments[0]))
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining,
		ReturnData: [][]byte{[]byte(emergencyHeadCarrierFunction), bytes.Clone(head.Token),
			binary.BigEndian.AppendUint64(nil, head.Version), effect}}, nil
}

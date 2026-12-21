package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootNativeReplicaFunctionName is the selected native destination operation.
// The call identifies a selected root; the data itself grants no authority.
const RootNativeReplicaFunctionName = "DRWAApplyRootReplica"

func rootNativeReplicaData(transition []byte, phase RootFencePhase, shard uint32) []byte {
	return []byte(RootNativeReplicaFunctionName + "@" + hexEncode(transition) + "@" +
		hexEncode([]byte{byte(phase)}) + "@" + hexEncode(binary.BigEndian.AppendUint32(nil, shard)))
}

func rootNativeReplicaAsyncData(transition []byte, phase RootFencePhase, shard uint32) []byte {
	route := binary.BigEndian.AppendUint32([]byte{byte(phase)}, shard)
	return []byte("@" + hexEncode(transition) + "@" + hexEncode(route))
}

// RootNativePhaseEmitter uses the existing native asynchronous result route.
// The destination still must authenticate the original and selected root.
type RootNativePhaseEmitter struct{}

func NewRootNativePhaseEmitter() *RootNativePhaseEmitter { return &RootNativePhaseEmitter{} }
func (e *RootNativePhaseEmitter) IsInterfaceNil() bool   { return e == nil }

func (e *RootNativePhaseEmitter) BuildRootPhase(selected RootSelectedRecord, phase RootFencePhase, perShard uint64) (*vmcommon.VMOutput, error) {
	if e == nil || phase < RootFenceDisseminating || phase > RootFenceClearConvergence ||
		len(selected.TransitionID) == 0 || len(selected.Shards) == 0 ||
		len(selected.Shards) > maxCarrierLegs || perShard == 0 {
		return nil, ErrRootEffectivity
	}
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok,
		OutputAccounts: make(map[string]*vmcommon.OutputAccount, len(selected.Shards))}
	for index, shard := range selected.Shards {
		if shard != uint32(index) {
			return nil, ErrRootEffectivity
		}
		address := registryDeltaSystemAddress(shard)
		if bytes.Equal(address, core.ESDTSCAddress) {
			return nil, ErrRootEffectivity
		}
		out.OutputAccounts[string(address)] = &vmcommon.OutputAccount{
			Address: address, BalanceDelta: big.NewInt(0),
			OutputTransfers: []vmcommon.OutputTransfer{{
				Index: shard + 1, Value: big.NewInt(0), GasLimit: perShard,
				Data:      rootNativeReplicaData(selected.TransitionID, phase, shard),
				AsyncData: rootNativeReplicaAsyncData(selected.TransitionID, phase, shard),
				CallType:  vmData.AsynchronousCall, SenderAddress: bytes.Clone(core.ESDTSCAddress),
			}},
		}
	}
	return out, nil
}

// RootReplicaPaidSource must authenticate the canonical metachain result and
// its paying original against the exact retained phase, then return its pinned
// price. A shard cannot infer any of these from the transfer data.
type RootReplicaPaidSource interface {
	RootNativeReplicaSource
	VerifyPaidRootResult(RootSelectedRecord, RootFencePhase, uint32, []byte, []byte) (RootGasPhaseQuote, []byte, error)
}

// RootNativeReplicaCarrier spends the selected original's destination
// partition while the installed replica writer applies the object and ACK in
// one native journal. No source is supplied by default.
type RootNativeReplicaCarrier struct {
	writer *RootNativeReplicaWriter
	source RootReplicaPaidSource
}

func NewRootNativeReplicaCarrier(writer *RootNativeReplicaWriter) (*RootNativeReplicaCarrier, error) {
	if writer == nil || writer.base == nil {
		return nil, ErrRootEffectivity
	}
	source, ok := writer.source.(RootReplicaPaidSource)
	if !ok || source.IsInterfaceNil() {
		return nil, ErrRootEffectivity
	}
	return &RootNativeReplicaCarrier{writer: writer, source: source}, nil
}

func (c *RootNativeReplicaCarrier) IsInterfaceNil() bool { return c == nil }

func InstallRootNativeReplicaCarrier(builtIns vmcommon.BuiltInFunctionContainer,
	accounts state.AccountsAdapter, carrier *RootNativeReplicaCarrier) error {
	if check.IfNil(builtIns) || check.IfNil(accounts) || carrier == nil || carrier.writer == nil ||
		carrier.writer.base == nil || carrier.writer.base.codec.state.accounts != accounts {
		return ErrRootEffectivity
	}
	return builtIns.Add(RootNativeReplicaFunctionName, carrier)
}

func (c *RootNativeReplicaCarrier) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if input == nil {
		return nil, ErrRootEffectivity
	}
	out, _, err := c.Drive(input, input.GasProvided)
	return out, err
}

func (*RootNativeReplicaCarrier) SetNewGasConfig(*vmcommon.GasCost) {}
func (*RootNativeReplicaCarrier) IsActive() bool                    { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (*RootNativeReplicaCarrier) IsDRWANativeCarrier() bool { return true }

func (c *RootNativeReplicaCarrier) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if c == nil || c.writer == nil || c.source == nil || input == nil ||
		input.CallType != vmData.AsynchronousCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.Function != RootNativeReplicaFunctionName || len(input.Arguments) != 3 ||
		len(input.ESDTTransfers) != 0 || input.GasLocked != 0 || available > input.GasProvided ||
		len(input.RelayerAddr) != 0 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(c.writer.shard)) ||
		len(input.OriginalTxHash) != common.HashSize || len(input.CurrentTxHash) != common.HashSize {
		return nil, 0, ErrRootEffectivity
	}
	b, err := c.writer.selected()
	if err != nil || !bytes.Equal(input.Arguments[0], b.selected.TransitionID) ||
		len(input.Arguments[1]) != 1 || len(input.Arguments[2]) != 4 ||
		RootFencePhase(input.Arguments[1][0]) < RootFenceDisseminating ||
		RootFencePhase(input.Arguments[1][0]) > RootFenceClearConvergence ||
		binary.BigEndian.Uint32(input.Arguments[2]) != c.writer.shard {
		return nil, 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	phase := RootFencePhase(input.Arguments[1][0])
	route := binary.BigEndian.AppendUint32([]byte{byte(phase)}, c.writer.shard)
	if input.AsyncArguments == nil || !bytes.Equal(input.AsyncArguments.CallID, b.selected.TransitionID) ||
		!bytes.Equal(input.AsyncArguments.CallerCallID, route) {
		return nil, 0, ErrRootEffectivity
	}
	price, payer, err := c.source.VerifyPaidRootResult(rootSelectedCopy(b.selected), phase, c.writer.shard,
		bytes.Clone(input.OriginalTxHash), bytes.Clone(input.CurrentTxHash))
	if err != nil || len(payer) != len(core.ESDTSCAddress) ||
		!bytes.Equal(input.OriginalCallerAddr, payer) ||
		price.Destination == 0 || price.Success == 0 || price.Refund == 0 || price.Completion == 0 {
		return nil, 0, ErrRootEffectivity
	}
	leg, err := carrierLegGas(CarrierPrice{Destination: price.Destination, Success: price.Success,
		Refund: price.Refund, Completion: price.Completion})
	if err != nil {
		return nil, 0, ErrCarrierFunding
	}
	if available < leg {
		return nil, 0, ErrCarrierUnderfunded
	}
	if err = c.writer.Apply(phase); err != nil {
		return nil, 0, err
	}
	remaining := available - price.Destination
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining,
			ReturnData: [][]byte{[]byte(RootNativeReplicaFunctionName), bytes.Clone(b.selected.TransitionID), {byte(phase)}}},
		remaining, nil
}

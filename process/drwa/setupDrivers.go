package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The driver operations of the setup half: direct calls of any account to the
// metachain ESDT system contract, paid by their sender; the node's own state
// decides, not the sender (owner decisions 29.2 A, 29.7 A, 25.3 A, as for the
// registration's and the bootstrap phase's drivers; who may drive them is
// point 73.7 of the setup half's decision table). EXPERIMENTAL names and
// argument forms. Presenting a shard's acknowledgement of a setup phase is
// the one operation of every phase (PhaseAcknowledgeFunctionName).
const (
	// SetupPhaseOpenFunctionName opens a setup phase the shards produce
	// (readiness while the token is SETUP, quiescence while SETUP_SEALED) and
	// asks every execution shard for it. Arguments: the token, the phase.
	SetupPhaseOpenFunctionName = "DRWAOpenSetupPhase"
	// SetupPhaseRedriveFunctionName asks one shard again whose outcome has
	// not arrived. Arguments: the token, the phase, the shard (four bytes).
	SetupPhaseRedriveFunctionName = "DRWARedriveSetupPhase"
	// LifecycleSealRedriveFunctionName sends the metachain's current
	// lifecycle state of a token (the setup seal, or OPEN) again to one shard
	// whose outcome has not arrived. Arguments: the token, the shard (four
	// bytes).
	LifecycleSealRedriveFunctionName = "DRWARedriveLifecycleSeal"
)

// ErrSetupDriver refuses a driver call that is not the exact operation.
var ErrSetupDriver = errors.New("DRWA setup driver operation refused")

// SetupDrivers runs the driver operations of the setup half and applies the
// native callbacks of the setup half's shard calls. Each runs inside the
// native call that carries it and neither commits nor reverts; a refused
// operation is an error and the native processor reverts what the call wrote.
type SetupDrivers struct {
	origin *SetupOrigin
	// headers is the node's time source; nil until SetHeaderTimeSource, and
	// every driver operation is refused until then.
	headers HeaderTimeSource
}

// SetHeaderTimeSource gives the drivers, once, the node's time source over
// the same store.
func (d *SetupDrivers) SetHeaderTimeSource(source HeaderTimeSource) error {
	if d == nil || check.IfNil(source) || d.headers != nil || source.GetAccountsAdapter() != d.origin.codec.state.accounts {
		return ErrSetupDriver
	}
	d.headers = source
	return nil
}

// NewSetupDrivers creates the drivers over the node's setup origin. It reads
// no state.
func NewSetupDrivers(origin *SetupOrigin) (*SetupDrivers, error) {
	if origin == nil {
		return nil, ErrSetupDriver
	}
	return &SetupDrivers{origin: origin}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (d *SetupDrivers) IsInterfaceNil() bool { return d == nil }

// IsSetupDriver tells whether function names one of these operations.
func IsSetupDriver(function string) bool {
	switch function {
	case SetupPhaseOpenFunctionName, SetupPhaseRedriveFunctionName, LifecycleSealRedriveFunctionName:
		return true
	}
	return false
}

// Drive runs one driver call with available gas units of that call. It
// returns the carrier results the operation produced, for the caller to add
// to the call's output, and what is left of the gas.
func (d *SetupDrivers) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if input == nil || input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return nil, 0, ErrSetupDriver
	}
	// A driver operation runs only in a block the node's time source has
	// evaluated (K.13 P07: "Only under the joint predicate can protected
	// consumer become eligible; ordinary path remains upstream"): with no
	// header-time context it is refused before anything is read or written.
	// The context is established once, at entry; it is no guarantee about
	// the context during the rest of the call.
	if check.IfNil(d.headers) {
		return nil, 0, ErrSetupDriver
	}
	if _, err := d.headers.EvaluatedHeaderTimeContext(); err != nil {
		return nil, 0, errors.Join(ErrSetupDriver, err)
	}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	arguments := input.Arguments
	switch input.Function {
	case SetupPhaseOpenFunctionName:
		if len(arguments) != 2 {
			return nil, 0, ErrSetupDriver
		}
		remaining, err := d.origin.OpenPhase(output, bytes.Clone(arguments[0]), string(arguments[1]), available)
		if err != nil {
			return nil, 0, errors.Join(ErrSetupDriver, err)
		}
		return output, remaining, nil
	case SetupPhaseRedriveFunctionName:
		shard, exact := uint32(0), false
		if len(arguments) == 3 {
			shard, exact = registrationDriverIndex(arguments[2])
		}
		if !exact {
			return nil, 0, ErrSetupDriver
		}
		remaining, err := d.origin.Redrive(output, bytes.Clone(arguments[0]), string(arguments[1]), shard, available)
		if err != nil {
			return nil, 0, errors.Join(ErrSetupDriver, err)
		}
		return output, remaining, nil
	case LifecycleSealRedriveFunctionName:
		shard, exact := uint32(0), false
		if len(arguments) == 2 {
			shard, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrSetupDriver
		}
		remaining, err := d.redriveSeal(output, bytes.Clone(arguments[0]), shard, available)
		if err != nil {
			return nil, 0, errors.Join(ErrSetupDriver, err)
		}
		return output, remaining, nil
	}
	return nil, 0, ErrSetupDriver
}

// redriveSeal sends the state the metachain itself holds: the seal under the
// binding of its phase as the node's state gives it now, or OPEN.
func (d *SetupDrivers) redriveSeal(output *vmcommon.VMOutput, token []byte, shard uint32, available uint64) (uint64, error) {
	seal := d.origin.args.Seal
	epoch, held, _, err := seal.current(token)
	if err != nil {
		return 0, err
	}
	var binding []byte
	switch held {
	case "SETUP_SEALED", "OPEN":
		if held == "OPEN" && !d.origin.openEvidenceRequired {
			break
		}
		t, e := d.origin.transition(token, held)
		if e != nil {
			return 0, e
		}
		if _, binding, e = (&convergenceRecords{codec: d.origin.codec, maxShards: len(t.shards)}).encode(t); e != nil {
			return 0, e
		}
	default:
		return 0, ErrSetupDriver
	}
	return seal.Redrive(output, token, epoch, held, binding, shard, available)
}

// Outcome applies the native callback of a shard call of the setup half to
// the funding of its leg: the callback of a setup phase call, or of a
// lifecycle seal call (the seal, OPEN). It returns the completion work the
// callback costs. An error means the call is neither: nothing was written,
// and the contract answers the call as it answers any other. The two forms
// are told apart, and from the registry delta's and the bootstrap state's,
// by the function name in their second argument.
func (d *SetupDrivers) Outcome(input *vmcommon.ContractCallInput) (uint64, error) {
	if input == nil || len(input.Arguments) < 2 {
		return 0, ErrSetupDriver
	}
	switch string(input.Arguments[1]) {
	case SetupPhaseFunctionName:
		_, result, err := d.origin.Outcome(input)
		if err != nil {
			return 0, errors.Join(ErrSetupDriver, err)
		}
		return result.Completion, nil
	case LifecycleSealFunctionName:
		_, result, err := d.origin.args.Seal.Outcome(input)
		if err != nil {
			return 0, errors.Join(ErrSetupDriver, err)
		}
		return result.Completion, nil
	}
	return 0, ErrSetupDriver
}

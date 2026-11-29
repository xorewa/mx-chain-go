package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The driver operations of the bootstrap phase and of every phase's
// acknowledgement: direct calls of any account to the metachain ESDT system
// contract, paid by their sender; the retained records and the evidence
// decide, not the sender (owner decisions 29.2 A, 29.7 A, 25.3 A, as for the
// registration's drivers). EXPERIMENTAL names and argument forms.
const (
	// BootstrapStateReplicateFunctionName sends the bootstrap state of a
	// registered token to every execution shard. Argument: the token.
	BootstrapStateReplicateFunctionName = "DRWAReplicateBootstrapState"
	// BootstrapStateRedriveFunctionName sends it again to one shard whose
	// outcome has not arrived. Arguments: the token, the shard (four bytes).
	BootstrapStateRedriveFunctionName = "DRWARedriveBootstrapState"
	// PhaseAcknowledgeFunctionName presents canonical-final evidence of one
	// shard's acknowledgement of one phase of a token, for every family and
	// phase the node's presenter has a source for. Arguments: family, phase,
	// token, shard (four bytes), the hash of the executed shard header in
	// which the acknowledgement is final, the evidence, then what the
	// family's own check requires.
	PhaseAcknowledgeFunctionName = "DRWAAcknowledgePhase"
	// ActivationStateReplicateFunctionName sends the activation of a token
	// to every execution shard. Arguments: the token, then one material for
	// the genesis CEB's manifest/profile and for each of its other
	// dependencies, in the body's order.
	ActivationStateReplicateFunctionName = "DRWAReplicateActivationState"
	// ActivationStateRedriveFunctionName sends it again to one shard whose
	// outcome has not arrived. Arguments: the token, the shard (four bytes),
	// then the same materials.
	ActivationStateRedriveFunctionName = "DRWARedriveActivationState"
)

// ErrPhaseDriver refuses a driver call that is not the exact operation.
var ErrPhaseDriver = errors.New("DRWA phase driver operation refused")

// PhaseDrivers runs these driver operations. Each runs inside the native call
// that carries it and neither commits nor reverts; a refused operation is an
// error and the native processor reverts what the call wrote.
type PhaseDrivers struct {
	bootstrap *BootstrapStateOrigin
	presenter *PhaseAcknowledgements
	// activation is the producer of the activation-state call; nil until
	// SetActivation, and its two operations are refused until then.
	activation *ActivationStateOrigin
	// acknowledgePrice is the gas one DRWAAcknowledgePhase call is charged
	// for the node's verification of the evidence it carries. Zero until
	// SetAcknowledgePrice: the operation is refused until then, so that no
	// node verifies evidence for nothing.
	acknowledgePrice uint64
	// headers is the node's time source; nil until SetHeaderTimeSource, and
	// every driver operation is refused until then.
	headers HeaderTimeSource
}

// SetHeaderTimeSource gives the drivers, once, the node's time source. (The
// setup drivers also require it to be over their origin's store; these
// drivers hold no store of their own to compare.)
func (d *PhaseDrivers) SetHeaderTimeSource(source HeaderTimeSource) error {
	if d == nil || check.IfNil(source) || d.headers != nil {
		return ErrPhaseDriver
	}
	d.headers = source
	return nil
}

// SetAcknowledgePrice gives the drivers, once, the price of one phase
// acknowledgement. It has no default.
func (d *PhaseDrivers) SetAcknowledgePrice(price uint64) error {
	if d == nil || price == 0 || d.acknowledgePrice != 0 {
		return ErrPhaseDriver
	}
	d.acknowledgePrice = price
	return nil
}

// AcknowledgesPhases tells whether the phase acknowledgement has its price.
func (d *PhaseDrivers) AcknowledgesPhases() bool { return d != nil && d.acknowledgePrice != 0 }

// SetActivation gives the drivers, once, the producer of the
// activation-state call.
func (d *PhaseDrivers) SetActivation(activation *ActivationStateOrigin) error {
	if d == nil || activation == nil || d.activation != nil {
		return ErrPhaseDriver
	}
	d.activation = activation
	return nil
}

// NewPhaseDrivers creates the drivers over the node's bootstrap-state origin
// and its presenter. It reads no state.
func NewPhaseDrivers(bootstrap *BootstrapStateOrigin, presenter *PhaseAcknowledgements) (*PhaseDrivers, error) {
	if bootstrap == nil || presenter == nil {
		return nil, ErrPhaseDriver
	}
	return &PhaseDrivers{bootstrap: bootstrap, presenter: presenter}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (d *PhaseDrivers) IsInterfaceNil() bool { return d == nil }

// BootstrapReadinessPhase is the phase of the bootstrap readiness family.
const BootstrapReadinessPhase = bootstrapReadinessPhase

// PhaseDriverFunctionNames are the names of these operations.
func PhaseDriverFunctionNames() []string {
	return []string{BootstrapStateReplicateFunctionName, BootstrapStateRedriveFunctionName, PhaseAcknowledgeFunctionName,
		ActivationStateReplicateFunctionName, ActivationStateRedriveFunctionName}
}

// IsPhaseDriver tells whether function names one of these operations.
func IsPhaseDriver(function string) bool {
	switch function {
	case BootstrapStateReplicateFunctionName, BootstrapStateRedriveFunctionName, PhaseAcknowledgeFunctionName,
		ActivationStateReplicateFunctionName, ActivationStateRedriveFunctionName:
		return true
	}
	return false
}

// Drive runs one driver call with available gas units of that call. It
// returns the carrier results the operation produced, for the caller to add
// to the call's output, and what is left of the gas.
func (d *PhaseDrivers) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if input == nil || input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return nil, 0, ErrPhaseDriver
	}
	// A driver operation runs only in a block the node's time source has
	// evaluated (K.13 P07: "Only under the joint predicate can protected
	// consumer become eligible; ordinary path remains upstream"): with no
	// header-time context at entry it is refused before anything is read or
	// written. The check is made once, at entry; it is no guarantee about
	// the context during the rest of the call.
	if check.IfNil(d.headers) {
		return nil, 0, ErrPhaseDriver
	}
	if _, err := d.headers.EvaluatedHeaderTimeContext(); err != nil {
		return nil, 0, errors.Join(ErrPhaseDriver, err)
	}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	arguments := input.Arguments
	switch input.Function {
	case BootstrapStateReplicateFunctionName:
		if len(arguments) != 1 {
			return nil, 0, ErrPhaseDriver
		}
		remaining, err := d.bootstrap.Replicate(output, bytes.Clone(arguments[0]), available)
		if err != nil {
			return nil, 0, errors.Join(ErrPhaseDriver, err)
		}
		return output, remaining, nil
	case BootstrapStateRedriveFunctionName:
		shard, exact := uint32(0), false
		if len(arguments) == 2 {
			shard, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrPhaseDriver
		}
		remaining, err := d.bootstrap.Redrive(output, bytes.Clone(arguments[0]), shard, available)
		if err != nil {
			return nil, 0, errors.Join(ErrPhaseDriver, err)
		}
		return output, remaining, nil
	case ActivationStateReplicateFunctionName:
		if d.activation == nil || len(arguments) < 1 {
			return nil, 0, ErrPhaseDriver
		}
		remaining, err := d.activation.Replicate(output, bytes.Clone(arguments[0]), cloneFields(arguments[1:]), available)
		if err != nil {
			return nil, 0, errors.Join(ErrPhaseDriver, err)
		}
		return output, remaining, nil
	case ActivationStateRedriveFunctionName:
		shard, exact := uint32(0), false
		if d.activation != nil && len(arguments) >= 2 {
			shard, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrPhaseDriver
		}
		remaining, err := d.activation.Redrive(output, bytes.Clone(arguments[0]), shard, cloneFields(arguments[2:]), available)
		if err != nil {
			return nil, 0, errors.Join(ErrPhaseDriver, err)
		}
		return output, remaining, nil
	case PhaseAcknowledgeFunctionName:
		shard, exact := uint32(0), false
		if len(arguments) >= 6 {
			shard, exact = registrationDriverIndex(arguments[3])
		}
		// Without its price the operation does not exist on this node; a call
		// that does not carry the price verifies nothing.
		if !exact || d.acknowledgePrice == 0 || available < d.acknowledgePrice {
			return nil, 0, ErrPhaseDriver
		}
		extra := cloneFields(arguments[6:])
		// The price is taken whether the shard was credited now or had been
		// credited with the same acknowledgement before: the verification ran.
		if err := d.presenter.Acknowledge(string(arguments[0]), string(arguments[1]), bytes.Clone(arguments[2]), shard,
			bytes.Clone(arguments[4]), bytes.Clone(arguments[5]), extra); err != nil {
			return nil, 0, errors.Join(ErrPhaseDriver, err)
		}
		return output, available - d.acknowledgePrice, nil
	}
	return nil, 0, ErrPhaseDriver
}

func cloneFields(fields [][]byte) [][]byte {
	out := make([][]byte, 0, len(fields))
	for _, field := range fields {
		out = append(out, bytes.Clone(field))
	}
	return out
}

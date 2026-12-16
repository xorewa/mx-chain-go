package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The driver operations of a registration: direct calls of any account to the
// metachain ESDT system contract, paid by their sender (owner decisions
// 29.2 A, 29.7 A, 25.3 A: the evidence and the retained records decide, not
// the sender). EXPERIMENTAL names and argument forms: Part B allocates wire
// names for DRWARegisterBootstrapIntent and DRWARegisterToken only.
const (
	// RegistrationReadinessFunctionName opens the readiness of a registered
	// token (E10, type materialization) once every shard acknowledged its
	// member. Argument: the token identifier.
	RegistrationReadinessFunctionName = "DRWAOpenRegistrationReadiness"
	// AdminEffectAcknowledgeFunctionName presents canonical-final evidence of
	// one applied admin leg. Arguments: effect identifier, leg (four bytes,
	// big-endian), evidence.
	AdminEffectAcknowledgeFunctionName = "DRWAAcknowledgeAdminEffect"
	// AdminEffectRedriveFunctionName sends one unacknowledged admin leg again.
	// Arguments: effect identifier, leg (four bytes, big-endian).
	AdminEffectRedriveFunctionName = "DRWARedriveAdminEffect"
	// RegistryDeltaRedriveFunctionName sends a member's delta again to one
	// shard that has not acknowledged it. Arguments: token identifier, shard
	// (four bytes, big-endian). The four-argument form presents the canonical
	// final member and marker proofs at the consuming B instead of redriving.
	RegistryDeltaRedriveFunctionName = "DRWARedriveRegistryDelta"
)

// registrationGenesisBinding is the binding a leg opened before activation
// names: the genesis CEB as the prepared binding, its epoch the genesis epoch
// (owner decision 33.1 A; Part A 4.1 Step 4: "CEB epoch 1").
const (
	registrationGenesisBinding = "PREPARED_CEB"
	registrationGenesisEpoch   = uint64(1)
)

// ErrRegistrationDriver refuses a driver call that is not the exact admitted
// operation on a member, an effect or a leg this node holds.
var ErrRegistrationDriver = errors.New("DRWA registration driver operation refused")

// IsRegistrationDriver tells whether function names a driver operation.
func IsRegistrationDriver(function string) bool {
	for _, name := range RegistrationDriverFunctionNames() {
		if name == function {
			return true
		}
	}
	return false
}

// RegistrationDriverFunctionNames are the registration's driver operations.
func RegistrationDriverFunctionNames() []string {
	return []string{RegistrationReadinessFunctionName, AdminEffectAcknowledgeFunctionName, AdminEffectRedriveFunctionName,
		RegistryDeltaRedriveFunctionName, ProgrammeAuthorityInstallFunctionName}
}

// RegistrationFamilyReader gives the family of a token from the metachain's
// own token record. A caller of a driver never supplies it.
type RegistrationFamilyReader interface {
	TokenFamily(tokenID []byte) ([]byte, error)
	IsInterfaceNil() bool
}

// ArgsRegistrationDrivers holds the owners the drivers act through, all over
// the metachain node's account store. No value has a default.
type ArgsRegistrationDrivers struct {
	Members   *RegistrationEffectsOwner
	Readiness *BurnForAllReadiness
	Effects   *AdminEffects
	Families  RegistrationFamilyReader
	// Installation installs a registered token's programme authority sets
	// (Part A L2347-2351). Optional: without it that operation is refused.
	Installation *ProgrammeAuthorityInstallation
}

// RegistrationDrivers runs the driver operations. Each runs inside the native
// call that carries it and neither commits nor reverts; a refused operation is
// an error, and the native processor reverts what the call wrote.
type RegistrationDrivers struct {
	args ArgsRegistrationDrivers
}

// NewRegistrationDrivers creates the drivers. It reads no state.
func NewRegistrationDrivers(args ArgsRegistrationDrivers) (*RegistrationDrivers, error) {
	if args.Members == nil || args.Readiness == nil || args.Effects == nil || check.IfNil(args.Families) {
		return nil, ErrRegistrationDriver
	}
	return &RegistrationDrivers{args: args}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (d *RegistrationDrivers) IsInterfaceNil() bool { return d == nil }

func registrationDriverIndex(argument []byte) (uint32, bool) {
	if len(argument) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(argument), true
}

// Drive runs one driver call with available gas units of that call. It
// returns the carrier results the operation produced, for the caller to add
// to the call's output, and what is left of the gas.
func (d *RegistrationDrivers) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if input == nil || input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return nil, 0, ErrRegistrationDriver
	}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	arguments := input.Arguments
	switch input.Function {
	case ProgrammeAuthorityInstallFunctionName:
		// DRWAInstallProgramAuthority@token@proofs: proofs is one frame with
		// one entry per set of the token's intent, in the intent's order; the
		// entry of a set that is already installed is empty.
		if d.args.Installation == nil || len(arguments) != 2 {
			return nil, 0, ErrRegistrationDriver
		}
		// The initial synthetic qualification's rule (owner decision 79,
		// answer 4), not a permanent restriction.
		if err := initialQualificationCaller(input.CallerAddr); err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		proofs, err := registrationBoundedFields(d.args.Installation.codec, arguments[1], 1, d.args.Installation.codec.maxBytes/2,
			d.args.Installation.codec.maxBytes)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		remaining, err := d.args.Installation.Install(bytes.Clone(arguments[0]), proofs, available)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		return output, remaining, nil
	case RegistrationReadinessFunctionName:
		if len(arguments) != 1 || len(input.CurrentTxHash) == 0 {
			return nil, 0, ErrRegistrationDriver
		}
		// "acknowledgment from every shard before any other effect of a
		// registration" (owner decision of 27 November 2026 for SP2-22).
		acknowledged, err := d.args.Members.MemberAcknowledged(arguments[0])
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		if !acknowledged {
			return nil, 0, ErrRegistrationDriver
		}
		family, err := d.args.Families.TokenFamily(bytes.Clone(arguments[0]))
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		// The origin identity of the effects is the driving transaction
		// (owner decision 29.3 A).
		remaining, err := d.args.Readiness.Open(output, BurnForAllReadinessRequest{TokenID: bytes.Clone(arguments[0]), Family: family,
			Origin: bytes.Clone(input.CurrentTxHash), Binding: registrationGenesisBinding, Epoch: registrationGenesisEpoch}, available)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		return output, remaining, nil
	case AdminEffectAcknowledgeFunctionName:
		leg, exact := uint32(0), false
		if len(arguments) == 3 {
			leg, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrRegistrationDriver
		}
		progress, err := d.args.Effects.Acknowledge(arguments[0], leg, arguments[2], available)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		return output, progress.Remaining, nil
	case AdminEffectRedriveFunctionName:
		leg, exact := uint32(0), false
		if len(arguments) == 2 {
			leg, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrRegistrationDriver
		}
		remaining, err := d.args.Effects.Redrive(output, arguments[0], leg, available)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		return output, remaining, nil
	case RegistryDeltaRedriveFunctionName:
		shard, exact := uint32(0), false
		if len(arguments) == 2 || len(arguments) == 4 {
			shard, exact = registrationDriverIndex(arguments[1])
		}
		if !exact {
			return nil, 0, ErrRegistrationDriver
		}
		if len(arguments) == 4 {
			result, err := d.args.Members.CreditCanonicalRegistryDelta(arguments[0], shard,
				arguments[2], arguments[3], available)
			if err != nil {
				return nil, 0, errors.Join(ErrRegistrationDriver, err)
			}
			return output, result.Remaining, nil
		}
		remaining, err := d.args.Members.Redrive(output, arguments[0], shard, available)
		if err != nil {
			return nil, 0, errors.Join(ErrRegistrationDriver, err)
		}
		return output, remaining, nil
	}
	return nil, 0, ErrRegistrationDriver
}

// SetInstallation gives the drivers, once, the owner that installs a
// registered token's programme authority sets. Until then that operation is
// refused.
func (d *RegistrationDrivers) SetInstallation(installation *ProgrammeAuthorityInstallation) error {
	if d == nil || installation == nil || d.args.Installation != nil {
		return ErrRegistrationDriver
	}
	d.args.Installation = installation
	return nil
}

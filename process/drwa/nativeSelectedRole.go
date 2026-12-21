package drwa

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
)

// ErrSelectedRole refuses a protected manager request without one exact
// selected current CEB role and a verified action carrying its native effect.
var ErrSelectedRole = errors.New("DRWA selected manager role refused")

// SelectedRoleAction is the action owner for a role grant. It supplies the
// canonical native effect only after verifying the relevant certificate,
// current CEB and gas at this lease's header. There is no default owner:
// until one is installed no positive role admission is possible.
type SelectedRoleAction interface {
	SelectRoleGrant(LeaseOperationCall, []byte, []byte, []byte, []byte) (AdminEffectRequest, uint64, error)
	IsInterfaceNil() bool
}

// NativeSelectedRoleCaller joins the selected CEB, the registered token,
// the ESDT contract's protected manager mutation and AdminEffects on the
// metachain. It has no public System-SC selector of its own.
type NativeSelectedRoleCaller struct {
	registration *RegistrationIngress
	origin       *SetupOrigin
	effects      *AdminEffects
	contract     vm.DRWASelectedRoleContract
	action       SelectedRoleAction
	coordinator  vmcommon.Coordinator
}

// NewNativeSelectedRoleCaller binds the existing owners over one account
// store. A nil action is intentional while the admission route is closed.
func NewNativeSelectedRoleCaller(registration *RegistrationIngress, origin *SetupOrigin,
	effects *AdminEffects, contract vm.DRWASelectedRoleContract, action SelectedRoleAction,
	coordinator vmcommon.Coordinator) (*NativeSelectedRoleCaller, error) {
	if registration == nil || origin == nil || effects == nil || check.IfNil(contract) ||
		check.IfNil(coordinator) || coordinator.SelfId() != core.MetachainShardId ||
		coordinator.NumberOfShards() != effects.args.Shards ||
		origin.codec == nil || effects.codec == nil || origin.codec.state.accounts != effects.codec.state.accounts ||
		contract.DRWAAccountStore() != effects.codec.state.accounts ||
		origin.args.Seal == nil || origin.args.Seal.codec.state.accounts != effects.codec.state.accounts ||
		effects.open == nil || effects.open.adminHistory != effects {
		return nil, ErrSelectedRole
	}
	return &NativeSelectedRoleCaller{registration: registration, origin: origin, effects: effects,
		contract: contract, action: action, coordinator: coordinator}, nil
}

// Grant is entered only by a metachain native operation under its original
// transaction lease. Selection and action authorization are read-only before
// the contract mutates the metachain record and opens the shard carrier in
// the same rollback journal. No proposed hash alone grants a role.
func (c *NativeSelectedRoleCaller) Grant(call LeaseOperationCall, token, target, role []byte) (*vmcommon.VMOutput, error) {
	if c == nil || check.IfNil(c.action) || call.candidate == nil || call.Operation == nil ||
		call.Context == nil || call.Boundary == nil || call.Input == nil || call.Accounts != c.origin.codec.state.accounts ||
		len(target) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(target) ||
		len(role) == 0 || !vmcommon.ValidateToken(token) {
		return nil, ErrSelectedRole
	}
	input := call.Input
	if input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.ESDTTransfers) != 0 || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return nil, ErrSelectedRole
	}
	if _, err := c.registration.AdmissionFor(call, token); err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	epoch, phase, hash, err := c.origin.args.Seal.current(token)
	if err != nil || phase != "SETUP" {
		return nil, keepNodeLocalFault(err, ErrSelectedRole)
	}
	account, err := c.origin.codec.state.systemAccount()
	if err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	raw, err := c.origin.codec.currentAdminBody(account, token, epoch, hash)
	if err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	decoder, err := newCEBDecoder(c.origin.codec)
	if err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	selected, err := decoder.AdminState(raw)
	if err != nil || !bytes.Equal(selected.token, token) || selected.epoch != epoch {
		return nil, ErrSelectedRole
	}
	bindings, err := c.origin.codec.decodeRoleBindings(selected.roleBindings)
	if err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	_, excluded := tokenAdminExcludedRoles[string(role)]
	_, supply := tokenAdminSupplyRoles[string(role)]
	listed := false
	for _, binding := range bindings {
		if !bytes.Equal(binding.role, role) {
			continue
		}
		for _, holder := range binding.holders {
			listed = listed || bytes.Equal(holder, target)
		}
	}
	if !listed || excluded || supply && !bytes.Equal(target, selected.supplyOrigin) {
		return nil, ErrSelectedRole
	}
	request, available, err := c.action.SelectRoleGrant(call, bytes.Clone(token), bytes.Clone(target), bytes.Clone(role), bytes.Clone(hash))
	if err != nil || available == 0 || request.Operation != "DRWAApplyTokenAdmin" ||
		!bytes.Equal(request.TokenID, token) || request.Epoch != epoch || request.Binding != "CURRENT_CEB" ||
		!bytes.Equal(request.TokenType, []byte(core.ESDTType(selected.tokenType).String())) ||
		len(request.Legs) != 1 || !bytes.Equal(request.Legs[0].Target, target) ||
		request.Legs[0].Shard != c.coordinator.ComputeId(target) {
		return nil, ErrSelectedRole
	}
	function, arguments, err := parsers.NewCallArgsParser().ParseData(string(request.Payload))
	if err != nil || function != core.BuiltInFunctionSetESDTRole || len(arguments) != 2 ||
		!bytes.Equal(arguments[0], token) || !bytes.Equal(arguments[1], role) {
		return nil, ErrSelectedRole
	}
	context := &selectedRoleMutation{token: bytes.Clone(token), target: bytes.Clone(target), role: bytes.Clone(role),
		effects: c.effects, request: request, available: available,
		output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(0)}}
	err = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
		return c.contract.ApplyDRWASelectedRole(context, token, target, role)
	})
	if err != nil {
		return nil, errors.Join(ErrSelectedRole, err)
	}
	context.output.GasRemaining = context.remaining
	return context.output, nil
}

type selectedRoleMutation struct {
	token, target, role []byte
	effects             *AdminEffects
	request             AdminEffectRequest
	available           uint64
	remaining           uint64
	output              *vmcommon.VMOutput
}

func (c *selectedRoleMutation) IsInterfaceNil() bool { return c == nil }

func (c *selectedRoleMutation) VerifyManagerMutation(token, manager []byte, operation string, arguments [][]byte) error {
	if c == nil || !bytes.Equal(manager, vm.DRWAManagerAddress) || !bytes.Equal(token, c.token) ||
		operation != "setSpecialRole" || len(arguments) != 3 || !bytes.Equal(arguments[0], c.token) ||
		!bytes.Equal(arguments[1], c.target) || !bytes.Equal(arguments[2], c.role) {
		return ErrSelectedRole
	}
	return nil
}

func (c *selectedRoleMutation) CarryManagerEffect(token []byte, operation string, arguments [][]byte) error {
	if err := c.VerifyManagerMutation(token, vm.DRWAManagerAddress, operation, arguments); err != nil {
		return err
	}
	_, remaining, err := c.effects.Open(c.output, c.request, c.available)
	if err != nil {
		return err
	}
	c.remaining = remaining
	return nil
}

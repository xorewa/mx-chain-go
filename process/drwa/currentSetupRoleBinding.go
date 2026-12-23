package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// CurrentSetupRoleBinding is the execution shard's current CEB binding for
// one protected SETUP role grant. The lifecycle seal independently requires
// local readiness and an unsealed SETUP epoch; this owner verifies the exact
// role/EOA against the current CEB stored on this shard. No unlisted role,
// foreign shard, contract target or other admin function is admitted.
type CurrentSetupRoleBinding struct{ shard *SetupShard }

// NewCurrentSetupRoleBinding binds the destination to its installed setup
// shard, which owns the current CEB and the shard's native account store.
func NewCurrentSetupRoleBinding(shard *SetupShard) (*CurrentSetupRoleBinding, error) {
	if shard == nil || shard.codec == nil || shard.args.Coordinator == nil {
		return nil, ErrSetupAdminState
	}
	return &CurrentSetupRoleBinding{shard: shard}, nil
}

func (s *CurrentSetupRoleBinding) IsInterfaceNil() bool { return s == nil }

// VerifyAdminEffect is read-only and runs before the inner native role
// built-in. Its predecessor and result hashes are checked by that native
// destination against the actual local role state.
func (s *CurrentSetupRoleBinding) VerifyAdminEffect(effect AdminEffect) error {
	if s == nil || effect.Binding != "CURRENT_CEB" || effect.Operation != "DRWAApplyTokenAdmin" ||
		effect.Function != core.BuiltInFunctionSetESDTRole || effect.Epoch == 0 ||
		len(effect.ActionID) != 0 || len(effect.PlanDigest) != 0 || effect.PlanStep != nil ||
		!vmcommon.ValidateToken(effect.TokenID) || len(effect.Arguments) != 2 ||
		!bytes.Equal(effect.Arguments[0], effect.TokenID) ||
		len(effect.Target) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(effect.Target) ||
		effect.TargetShard != s.shard.args.Coordinator.SelfId() ||
		s.shard.args.Coordinator.ComputeId(effect.Target) != effect.TargetShard {
		return ErrSetupAdminState
	}
	role := effect.Arguments[1]
	if len(role) == 0 {
		return ErrSetupAdminState
	}
	if _, excluded := tokenAdminExcludedRoles[string(role)]; excluded {
		return ErrSetupAdminState
	}
	account, err := s.shard.codec.state.systemAccount()
	if err != nil {
		return err
	}
	epoch, phase, _, err := lifecycleSealRead(s.shard.codec, account, effect.TokenID)
	if err != nil || epoch != effect.Epoch || phase != "SETUP" {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	hash, err := lifecycleSealCEB(s.shard.codec, account, effect.TokenID, epoch)
	if err != nil {
		return err
	}
	raw, err := s.shard.codec.currentAdminBody(account, effect.TokenID, epoch, hash)
	if err != nil {
		return err
	}
	decoder, err := newCEBDecoder(s.shard.codec)
	if err != nil {
		return err
	}
	selected, err := decoder.AdminState(raw)
	if err != nil {
		return errors.Join(ErrSetupAdminState, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(selected.token, effect.TokenID) || selected.epoch != epoch ||
		!bytes.Equal(effect.TokenType, []byte(core.ESDTType(selected.tokenType).String())) {
		return ErrSetupAdminState
	}
	if _, supply := tokenAdminSupplyRoles[string(role)]; supply && !bytes.Equal(effect.Target, selected.supplyOrigin) {
		return ErrSetupAdminState
	}
	bindings, err := s.shard.codec.decodeRoleBindings(selected.roleBindings)
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		if !bytes.Equal(binding.role, role) {
			continue
		}
		for _, holder := range binding.holders {
			if bytes.Equal(holder, effect.Target) {
				return nil
			}
		}
	}
	return ErrSetupAdminState
}

var _ AdminEffectBindingSource = (*CurrentSetupRoleBinding)(nil)

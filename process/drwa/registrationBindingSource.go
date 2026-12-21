package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
)

// ErrRegistrationBinding refuses a protected admin leg that is not a
// readiness leg of a registered token this shard has not yet activated.
var ErrRegistrationBinding = errors.New("DRWA registration binding refused")

// registrationReadinessOperation is the operation both readiness effects of a
// registration carry (typeMaterialization.go, burnForAllReadiness.go).
const registrationReadinessOperation = "DRWAApplyTokenAdmin"

// RegistrationBindingSource is an execution shard's AdminEffectBindingSource
// for the legs a registration opens BEFORE the token's activation (SP2-32's
// carry into this row: "the shard's local binding source"; owner decision
// 33.1 A: such a leg names the genesis CEB as PREPARED_CEB, its epoch the
// genesis epoch; Part A E.20.3: the false shard state is established and
// acknowledged before activation; section 4.1: no CEB is current before
// activation).
//
// Before activation the shard holds no CEB, so it cannot compare a leg with
// one. What it can establish from its own state, and requires, is that the
// leg is one of the two readiness effects on a token it knows and has not
// activated:
//   - the leg names exactly PREPARED_CEB of the genesis epoch, with no
//     governed action, plan or plan step;
//   - its operation is the token-admin application and its inner effect is
//     the token's type materialisation or the removal of its burn-for-all
//     state, with exactly that function's arguments for exactly this token,
//     on the system account;
//   - the token is a member of this shard's registry;
//   - this shard holds neither a lifecycle record nor a current CEB pointer
//     of the token: once the token is activated here this source admits
//     nothing more for it.
//
// Every other leg is refused. The bindings of an activated token (current
// CEB, a prepared CEB of a requalification, a terminal plan) are other rows'
// sources; none exists on this line. It reads only.
type RegistrationBindingSource struct {
	codec *registrationRecords
}

// NewRegistrationBindingSource creates the source over a shard's store.
func NewRegistrationBindingSource(accounts state.AccountsAdapter, marshaller marshal.Marshalizer, hasher hashing.Hasher,
	recordBytes int) (*RegistrationBindingSource, error) {
	codec, err := newRegistrationRecords(accounts, marshaller, hasher, recordBytes)
	if err != nil {
		return nil, errors.Join(ErrRegistrationBinding, err)
	}
	return &RegistrationBindingSource{codec: codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (s *RegistrationBindingSource) IsInterfaceNil() bool { return s == nil }

// VerifyAdminEffect is AdminEffectBindingSource.
func (s *RegistrationBindingSource) VerifyAdminEffect(effect AdminEffect) error {
	if s == nil || effect.Binding != registrationGenesisBinding || effect.Epoch != registrationGenesisEpoch ||
		len(effect.ActionID) != 0 || len(effect.PlanDigest) != 0 || effect.PlanStep != nil ||
		effect.Operation != registrationReadinessOperation || !bytes.Equal(effect.Target, core.SystemAccountAddress) ||
		!vmcommon.ValidateToken(effect.TokenID) {
		return ErrRegistrationBinding
	}
	switch effect.Function {
	case core.ESDTSetTokenType:
		if len(effect.Arguments) != 2 || !bytes.Equal(effect.Arguments[0], effect.TokenID) || len(effect.TokenType) == 0 ||
			!bytes.Equal(effect.Arguments[1], effect.TokenType) {
			return ErrRegistrationBinding
		}
	case vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll:
		if len(effect.Arguments) != 1 || !bytes.Equal(effect.Arguments[0], effect.TokenID) {
			return ErrRegistrationBinding
		}
	default:
		return ErrRegistrationBinding
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return errors.Join(ErrRegistrationBinding, err)
	}
	native, isNative := account.(vmcommon.UserAccountHandler)
	if !isNative {
		return ErrRegistrationBinding
	}
	member, err := shardRegistryMarker(native, effect.TokenID)
	if err != nil || !member {
		return keepNodeLocalFault(err, ErrRegistrationBinding)
	}
	_, _, lifecycle, err := lifecycleSealRead(s.codec, account, effect.TokenID)
	if err != nil || lifecycle != nil {
		return keepNodeLocalFault(err, ErrRegistrationBinding)
	}
	tokenKey, err := s.codec.frame(effect.TokenID)
	if err != nil {
		return ErrRegistrationBinding
	}
	pointer, _, err := account.RetrieveValue(append([]byte(currentLocalPointerPrefix), tokenKey...))
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationBinding)
	} else if len(pointer) != 0 {
		return ErrRegistrationBinding
	}
	return nil
}

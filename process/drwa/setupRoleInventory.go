package drwa

import (
	"bytes"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
)

const setupRoleHistoryPrefix = core.ProtectedKeyPrefix + "DRWA@setupRoleHistory@"
const setupAdminWindowPrefix = core.ProtectedKeyPrefix + "DRWA@setupAdminWindow@"

// SetupRoleInventory is a bounded, protected per-token index of every
// account whose native roles were touched from first registry application.
// It retains removed holders too. The first member application, every role
// mutation and creator-role transfer must use this same owner; no absent
// index is interpreted as an empty list. The record bound caps history work;
// the additional storage and gas need qualification before installation.
type SetupRoleInventory struct {
	codec *registrationRecords
}

func NewSetupRoleInventory(args ArgsOpenEffects) (*SetupRoleInventory, error) {
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	return &SetupRoleInventory{codec: codec}, nil
}

func setupRoleHistoryKey(token []byte) []byte {
	return append([]byte(setupRoleHistoryPrefix), token...)
}

func setupAdminWindowKey(token []byte) []byte {
	return append([]byte(setupAdminWindowPrefix), token...)
}

func (i *SetupRoleInventory) decode(token, raw []byte) ([][]byte, error) {
	fields, err := i.codec.unframe(raw, 2)
	if err != nil || !bytes.Equal(fields[0], token) || len(fields[1])%len(core.SystemAccountAddress) != 0 {
		return nil, ErrSetupAdminState
	}
	var holders [][]byte
	for p := 0; p < len(fields[1]); p += len(core.SystemAccountAddress) {
		holder := fields[1][p : p+len(core.SystemAccountAddress)]
		if len(holders) != 0 && bytes.Compare(holders[len(holders)-1], holder) >= 0 {
			return nil, ErrSetupAdminState
		}
		holders = append(holders, bytes.Clone(holder))
	}
	return holders, nil
}

// initialValue is only called in the first authenticated registry delta's
// journal. It is never used to repair an existing membership or history.
func (i *SetupRoleInventory) initialValue(token, existing []byte) ([]byte, error) {
	if len(existing) != 0 || !vmcommon.ValidateToken(token) {
		return nil, ErrSetupAdminState
	}
	return i.codec.frame(token, nil)
}

func (i *SetupRoleInventory) read(token []byte) (state.UserAccountHandler, [][]byte, error) {
	account, err := i.codec.state.systemAccount()
	if err != nil {
		return nil, nil, err
	}
	raw, _, err := account.RetrieveValue(setupRoleHistoryKey(token))
	if err != nil {
		return nil, nil, keepNodeLocalFault(err, ErrSetupAdminState)
	} else if len(raw) == 0 {
		return nil, nil, ErrSetupAdminState
	}
	holders, err := i.decode(token, raw)
	return account, holders, err
}

// touch runs in the exact native role-mutating journal, including both
// parties of a creator transfer. A known holder needs no second write.
func (i *SetupRoleInventory) touch(token []byte, addresses ...[]byte) error {
	account, holders, err := i.read(token)
	if err != nil {
		return err
	}
	count := len(holders)
	for _, address := range addresses {
		if len(address) != len(core.SystemAccountAddress) {
			return ErrSetupAdminState
		}
		at := sort.Search(len(holders), func(n int) bool { return bytes.Compare(holders[n], address) >= 0 })
		if at < len(holders) && bytes.Equal(holders[at], address) {
			continue
		}
		holders = append(holders, nil)
		copy(holders[at+1:], holders[at:])
		holders[at] = bytes.Clone(address)
	}
	if count == len(holders) {
		return nil
	}
	raw, err := i.codec.frame(token, bytes.Join(holders, nil))
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(setupRoleHistoryKey(token), raw); err != nil {
		return err
	}
	return i.codec.state.accounts.SaveAccount(account)
}

// BindNativePreSealRoleInventory installs the registry inception writer,
// protected admin writer and shard confirmation reader as one construction.
// Reuse the already validated setup codec/bound, and reject split ownership
// before binding anything. No independent factory record-size choice exists.
func BindNativePreSealRoleInventory(shard *SetupShard, registry *ShardRegistry, admin *AdminEffectFunction) error {
	if shard == nil || registry == nil || admin == nil ||
		registry.accounts != shard.args.Accounts || admin.args.Accounts != shard.args.Accounts ||
		registry.shard != shard.args.Coordinator.SelfId() || admin.args.Shard != registry.shard ||
		registry.roleInventory != nil || admin.roleInventory != nil {
		return ErrSetupAdminState
	}
	index := &SetupRoleInventory{codec: shard.codec}
	if err := shard.SetPreSealAdminSource(&SetupNativePreSealAdminSource{shard: shard, index: index}); err != nil {
		return err
	}
	registry.roleInventory = index
	admin.roleInventory = index
	return nil
}

// SetupNativePreSealAdminSource is the Q9 B shard confirmation provider.
// In addition to the listed CEB facts it checks every previously touched
// local holder, including those not currently listed.
type SetupNativePreSealAdminSource struct {
	shard *SetupShard
	index *SetupRoleInventory
}

func NewSetupNativePreSealAdminSource(shard *SetupShard, index *SetupRoleInventory) (*SetupNativePreSealAdminSource, error) {
	if shard == nil || index == nil || shard.args.Accounts != index.codec.state.accounts {
		return nil, ErrSetupAdminState
	}
	return &SetupNativePreSealAdminSource{shard: shard, index: index}, nil
}

func (s *SetupNativePreSealAdminSource) IsInterfaceNil() bool { return s == nil }

func (s *SetupNativePreSealAdminSource) VerifyCompletePreSealAdminState(token []byte, epoch uint64, hash []byte, shard uint32, expected []byte) error {
	if s == nil || shard != s.shard.args.Coordinator.SelfId() {
		return ErrSetupAdminState
	}
	actual, err := setupExpectedAdmin(s.shard.codec, token, epoch, hash)
	if err != nil || !bytes.Equal(actual, expected) {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	if err = s.shard.VerifyLocalSetupAdminFacts(token, epoch, hash); err != nil {
		return err
	}
	_, holders, err := s.index.read(token)
	if err != nil {
		return err
	}
	account, err := s.shard.codec.state.systemAccount()
	if err != nil {
		return err
	}
	transfer, _, err := account.RetrieveValue(append([]byte(adminTransferRoleKeyPrefix), token...))
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	} else if len(transfer) != 0 {
		return ErrSetupAdminState
	}
	raw, err := s.shard.codec.currentAdminBody(account, token, epoch, hash)
	if err != nil {
		return err
	}
	body, err := decodeCEB(s.shard.codec, raw)
	if err != nil {
		return err
	}
	bindings, err := s.shard.codec.decodeRoleBindings(body.tokenAdminRoleBindings)
	if err != nil {
		return err
	}
	local := make(map[string]struct{})
	for _, binding := range bindings {
		for _, holder := range binding.holders {
			if s.shard.args.Coordinator.ComputeId(holder) == shard {
				local[string(holder)] = struct{}{}
			}
		}
	}
	for _, holder := range holders {
		if s.shard.args.Coordinator.ComputeId(holder) != shard {
			return ErrSetupAdminState
		}
		if _, listed := local[string(holder)]; listed {
			delete(local, string(holder))
			continue // Verified exact listed roles above.
		}
		loaded, e := s.shard.args.Accounts.GetExistingAccount(holder)
		if e != nil {
			return e
		}
		a, ok := loaded.(state.UserAccountHandler)
		if !ok || check.IfNil(a) || !bytes.Equal(a.AddressBytes(), holder) {
			return ErrSetupAdminState
		}
		raw, _, e := a.RetrieveValue(append([]byte(adminRolesKeyPrefix), token...))
		if e != nil {
			return keepNodeLocalFault(e, ErrSetupAdminState)
		} else if len(raw) > s.shard.codec.maxBytes {
			return ErrSetupAdminState
		}
		roles := &esdt.ESDTRoles{}
		if len(raw) != 0 && (s.shard.codec.marshaller.Unmarshal(roles, raw) != nil || len(roles.Roles) != 0) {
			return ErrSetupAdminState
		}
	}
	if len(local) != 0 {
		return ErrSetupAdminState
	}
	return nil
}

package systemSmartContracts

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrDRWABurnRoleRead signals that the metachain token record could not be
// read exactly. It is never absence of the role.
var ErrDRWABurnRoleRead = errors.New("DRWA metachain burn-for-all role read failed")

// DRWABurnRoleReader reads, from the ESDT system contract's own account in the
// metachain store, whether a token's record holds the burn-for-all special
// role (Part A E.20.2: the absence of the metachain role is an authoritative
// fact of its own). It reads the record the native contract writes; it writes
// nothing.
type DRWABurnRoleReader struct {
	accounts   state.AccountsAdapter
	marshaller marshal.Marshalizer
}

// NewDRWABurnRoleReader creates the reader of one metachain account store.
func NewDRWABurnRoleReader(accounts state.AccountsAdapter, marshaller marshal.Marshalizer) (*DRWABurnRoleReader, error) {
	if check.IfNil(accounts) || check.IfNil(marshaller) {
		return nil, ErrDRWABurnRoleRead
	}
	return &DRWABurnRoleReader{accounts: accounts, marshaller: marshaller}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (r *DRWABurnRoleReader) IsInterfaceNil() bool { return r == nil }

// HasBurnForAllRole returns whether the token's metachain record holds the
// burn-for-all role. A token without a record, an unreadable account and an
// undecodable or incomplete typed record are errors.
func (r *DRWABurnRoleReader) HasBurnForAllRole(tokenID []byte) (bool, error) {
	account, err := r.accounts.GetExistingAccount(bytes.Clone(core.ESDTSCAddress))
	if err != nil {
		return false, errors.Join(ErrDRWABurnRoleRead, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return false, ErrDRWABurnRoleRead
	}
	raw, _, err := user.RetrieveValue(bytes.Clone(tokenID))
	if err != nil {
		return false, errors.Join(ErrDRWABurnRoleRead, err)
	}
	if len(raw) == 0 {
		return false, ErrDRWABurnRoleRead
	}
	token := &ESDTDataV2{}
	if err = r.marshaller.Unmarshal(token, raw); err != nil {
		return false, errors.Join(ErrDRWABurnRoleRead, err)
	}
	// Match the typed native family and admin-record readers: only a
	// complete typed record can establish an authoritative role observation.
	if len(token.TokenType) == 0 {
		return false, ErrDRWABurnRoleRead
	}
	for _, holder := range token.SpecialRoles {
		if holder == nil {
			return false, ErrDRWABurnRoleRead
		}
	}
	return checkIfDefinedRoleExistsInToken(token, []byte(vmcommon.ESDTRoleBurnForAll)), nil
}

// TokenFamily returns the token type of the token's metachain record, the
// family a protected operation acts on (SP2-38: a driver's caller never
// supplies it). A token without a record, an unreadable account, an
// undecodable record and a record without a type are errors.
func (r *DRWABurnRoleReader) TokenFamily(tokenID []byte) ([]byte, error) {
	account, err := r.accounts.GetExistingAccount(bytes.Clone(core.ESDTSCAddress))
	if err != nil {
		return nil, errors.Join(ErrDRWABurnRoleRead, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return nil, ErrDRWABurnRoleRead
	}
	raw, _, err := user.RetrieveValue(bytes.Clone(tokenID))
	if err != nil {
		return nil, errors.Join(ErrDRWABurnRoleRead, err)
	}
	token := &ESDTDataV2{}
	if len(raw) == 0 || r.marshaller.Unmarshal(token, raw) != nil || len(token.TokenType) == 0 {
		return nil, ErrDRWABurnRoleRead
	}
	return bytes.Clone(token.TokenType), nil
}

// TokenAdminRecord returns the token's whole management record as the native
// contract wrote it (SP2-38: the setup seal's token-admin precondition). A
// token without a record, an unreadable account and an undecodable record are
// errors; nothing is defaulted.
func (r *DRWABurnRoleReader) TokenAdminRecord(tokenID []byte) (vm.DRWATokenAdminRecord, error) {
	var none vm.DRWATokenAdminRecord
	account, err := r.accounts.GetExistingAccount(bytes.Clone(core.ESDTSCAddress))
	if err != nil {
		return none, errors.Join(ErrDRWABurnRoleRead, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return none, ErrDRWABurnRoleRead
	}
	raw, _, err := user.RetrieveValue(bytes.Clone(tokenID))
	if err != nil {
		return none, errors.Join(ErrDRWABurnRoleRead, err)
	}
	token := &ESDTDataV2{}
	if len(raw) == 0 || r.marshaller.Unmarshal(token, raw) != nil || len(token.TokenType) == 0 {
		return none, ErrDRWABurnRoleRead
	}
	record := vm.DRWATokenAdminRecord{Owner: bytes.Clone(token.OwnerAddress), TokenType: bytes.Clone(token.TokenType),
		Mintable: token.Mintable, Burnable: token.Burnable, CanPause: token.CanPause, CanFreeze: token.CanFreeze, CanWipe: token.CanWipe,
		Upgradable: token.Upgradable, CanChangeOwner: token.CanChangeOwner, IsPaused: token.IsPaused,
		CanAddSpecialRoles: token.CanAddSpecialRoles, NFTCreateStopped: token.NFTCreateStopped,
		CanTransferNFTCreateRole: token.CanTransferNFTCreateRole, CanCreateMultiShard: token.CanCreateMultiShard}
	for _, holder := range token.SpecialRoles {
		if holder == nil {
			return none, ErrDRWABurnRoleRead
		}
		entry := vm.DRWATokenRoleHolder{Address: bytes.Clone(holder.Address)}
		for _, role := range holder.Roles {
			entry.Roles = append(entry.Roles, bytes.Clone(role))
		}
		record.Roles = append(record.Roles, entry)
	}
	return record, nil
}

package systemSmartContracts

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// errDRWAManager refuses a protected manager operation that is not the exact
// verified admin mutation of a regulated token.
var errDRWAManager = errors.New("DRWA protected manager operation refused")

// drwaManagerSetSpecialRoleName names the mutation to the verified context:
// the native operation whose shared internal logic the protected path runs.
const drwaManagerSetSpecialRoleName = "setSpecialRole"

// drwaManagerContext is the protocol-only VerifiedDRWAAdminContext of Part A
// L3151-3161 as the ESDT system contract sees it. Only the native candidate
// owner supplies one; it is not built from a transaction's arguments, a
// caller address or a flag.
//
// VerifyManagerMutation authenticates the exact mutation: the token, the
// manager the token record holds (which must be the reserved manager the
// registration bound), the operation and its arguments, under the CEB state,
// certificates and governed action that apply. It is read-only.
//
// CarryManagerEffect is called after the metachain record is saved, inside the
// same native journal step: the context carries the mutation's shard effect by
// the protected admin leg (process/drwa AdminEffects). An error rolls the
// whole operation back.
type drwaManagerContext interface {
	VerifyManagerMutation(tokenID, manager []byte, operation string, arguments [][]byte) error
	CarryManagerEffect(tokenID []byte, operation string, arguments [][]byte) error
	IsInterfaceNil() bool
}

// selectedDRWAManagerContext is the internal boundary of the selected-role
// entry. The native token record, rather than a request field, must name the
// committed protocol manager. The caller still has to verify the exact
// selected role and carry its shard effect in the same operation.
type selectedDRWAManagerContext struct {
	owner   vm.DRWAManagerMutationContext
	context *vmContext
}

func (c selectedDRWAManagerContext) IsInterfaceNil() bool { return check.IfNil(c.owner) }

func (c selectedDRWAManagerContext) VerifyManagerMutation(tokenID, manager []byte, operation string, arguments [][]byte) error {
	if !bytes.Equal(manager, vm.DRWAManagerAddress) || operation != drwaManagerSetSpecialRoleName ||
		len(arguments) != 3 || !bytes.Equal(arguments[0], tokenID) {
		return errDRWAManager
	}
	return c.owner.VerifyManagerMutation(tokenID, manager, operation, arguments)
}

func (c selectedDRWAManagerContext) CarryManagerEffect(tokenID []byte, operation string, arguments [][]byte) error {
	// The manager mutation has saved the ESDT record in the native VM overlay.
	// This protected owner runs inside the same native account journal as the
	// admin carrier, so materialize that exact output before emitting a leg.
	updates := c.context.storageUpdate[string(core.ESDTSCAddress)]
	data, present := updates[string(tokenID)]
	if !present || len(data) == 0 || len(updates) != 1 {
		return errDRWAManager
	}
	account, err := c.context.userAccountsDB.LoadAccount(core.ESDTSCAddress)
	if err != nil {
		return err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) || !bytes.Equal(user.AddressBytes(), core.ESDTSCAddress) {
		return errDRWAManager
	}
	if err = user.SaveKeyValue(bytes.Clone(tokenID), bytes.Clone(data)); err != nil {
		return err
	}
	if err = c.context.userAccountsDB.SaveAccount(user); err != nil {
		return err
	}
	c.context.CleanStorageUpdates()
	return c.owner.CarryManagerEffect(tokenID, operation, arguments)
}

// ApplyDRWASelectedRole is the native ESDT contract's internal selected-role
// entry. It is not in Execute's public dispatch and grants no transaction
// admission. The installed metachain owner supplies a context which verifies
// the current CEB, selected action and exact role before this shared native
// mutation is allowed to save a record or carry a shard effect.
func (e *esdt) DRWAAccountStore() state.AccountsAdapter {
	context, native := e.eei.(*vmContext)
	if !native {
		return nil
	}
	return context.userAccountsDB
}

func (e *esdt) ApplyDRWASelectedRole(admin vm.DRWAManagerMutationContext, tokenID, address, role []byte) error {
	if check.IfNil(admin) || len(role) == 0 || len(tokenID) == 0 || len(address) == 0 {
		return errDRWAManager
	}
	e.mutExecution.Lock()
	defer e.mutExecution.Unlock()
	context, native := e.eei.(*vmContext)
	if !native || len(context.storageUpdate) != 0 || len(context.outputAccounts) != 0 || len(context.logs) != 0 ||
		len(context.output) != 0 {
		return errDRWAManager
	}
	snapshot := context.userAccountsDB.JournalLen()
	err := e.drwaManagerSetSpecialRoleLocked(selectedDRWAManagerContext{owner: admin, context: context}, tokenID, address, [][]byte{bytes.Clone(role)})
	if err != nil {
		if revert := context.userAccountsDB.RevertToSnapshot(snapshot); revert != nil {
			return errors.Join(errDRWAManager, err, revert)
		}
		context.CleanStorageUpdates()
	}
	return err
}

// drwaManagerSetSpecialRole is the reserved DRWA_SYSTEM_MANAGER path for a
// role grant (Part A L3156-3161, section 13 item 2): inside the metachain ESDT
// system contract, for a regulated token only, under a verified DRWA admin
// context only, it runs the shared internal role mutation of the native
// contract (setRolesForTokenAndAddress) and saves the record.
//
// It does not call the public setSpecialRole endpoint and forges no caller:
// the public endpoint keeps its own caller check and stays denied for a
// regulated token. It does not emit the native role fan-out either, which
// every shard refuses for a regulated token; the context carries the shard
// effect. Any refusal leaves the record, the outputs and the logs as they
// were.
func (e *esdt) drwaManagerSetSpecialRole(admin drwaManagerContext, tokenID, address []byte, roles [][]byte) error {
	e.mutExecution.Lock()
	defer e.mutExecution.Unlock()
	return e.drwaManagerSetSpecialRoleLocked(admin, tokenID, address, roles)
}

func (e *esdt) drwaManagerSetSpecialRoleLocked(admin drwaManagerContext, tokenID, address []byte, roles [][]byte) error {
	valid := len(roles) != 0 && e.isAddressValid(address) &&
		!isDefinedRoleInArgs(roles, []byte(core.ESDTRoleTransfer))
	return e.drwaManagerRegulatedLocked(admin, tokenID, valid, func(context *vmContext) error {
		arguments := append([][]byte{bytes.Clone(tokenID), bytes.Clone(address)}, roles...)
		return e.drwaManagerRoleMutation(context, admin, tokenID, address, roles, arguments)
	})
}

// drwaManagerUnsetSpecialRole shares the native role-revocation mutation
// (owner decision 50 B3). Create-role removal is exclusively the dedicated
// transfer/stop path; transfer-role changes are outside the selected DRWA
// profile. No public entry or ordinary role fan-out is admitted by this method.
func (e *esdt) drwaManagerUnsetSpecialRole(admin drwaManagerContext, tokenID, address []byte, roles [][]byte) error {
	valid := len(roles) != 0 && e.isAddressValid(address) &&
		!isDefinedRoleInArgs(roles, []byte(core.ESDTRoleTransfer))
	return e.drwaManagerRegulated(admin, tokenID, valid, func(context *vmContext) error {
		arguments := append([][]byte{bytes.Clone(tokenID), bytes.Clone(address)}, roles...)
		return e.drwaManagerMutation(context, admin, tokenID, "unSetSpecialRole",
			func(*ESDTDataV2) ([][]byte, error) { return arguments, nil },
			func(token *ESDTDataV2) error {
				if code := e.unsetRolesForTokenAndAddress(token, address, roles); code != vmcommon.Ok {
					return errors.New(context.returnMessage)
				}
				return nil
			})
	})
}

func (e *esdt) drwaManagerRoleMutation(context *vmContext, admin drwaManagerContext, tokenID, address []byte, roles, arguments [][]byte) error {
	return e.drwaManagerMutation(context, admin, tokenID, drwaManagerSetSpecialRoleName,
		func(*ESDTDataV2) ([][]byte, error) { return arguments, nil },
		func(token *ESDTDataV2) error {
			if _, code := e.setRolesForTokenAndAddress(token, address, roles); code != vmcommon.Ok {
				return errors.New(context.returnMessage)
			}
			return nil
		})
}

// drwaManagerMutation is the one frame of every protected manager mutation:
// the token record is loaded, the verified context authenticates the exact
// mutation against the manager the record holds, the native internal logic
// changes the record, the record is saved, and the context carries the shard
// effect. describe gives the arguments the context verifies and carries; it
// reads the record and changes nothing. A refusal at any point restores the
// record overlay and the return message; the native logic may send and log
// nothing.
func (e *esdt) drwaManagerMutation(context *vmContext, admin drwaManagerContext, tokenID []byte, operation string,
	describe func(*ESDTDataV2) ([][]byte, error), mutate func(*ESDTDataV2) error) (err error) {
	storage, message := context.storageUpdate[string(core.ESDTSCAddress)][string(tokenID)], context.returnMessage
	stored := storage != nil
	outputs, logs := len(context.outputAccounts), len(context.logs)
	defer func() {
		if err == nil {
			return
		}
		// Nothing of a refused mutation remains: neither the record overlay nor
		// a native message.
		if stored {
			context.storageUpdate[string(core.ESDTSCAddress)][string(tokenID)] = storage
		} else if updates := context.storageUpdate[string(core.ESDTSCAddress)]; updates != nil {
			delete(updates, string(tokenID))
		}
		context.returnMessage = message
	}()
	token, err := e.getExistingToken(tokenID)
	if err != nil {
		return errors.Join(errDRWAManager, err)
	}
	if len(token.OwnerAddress) == 0 {
		return errDRWAManager
	}
	arguments, err := describe(token)
	if err != nil {
		return errors.Join(errDRWAManager, err)
	}
	if err = admin.VerifyManagerMutation(bytes.Clone(tokenID), bytes.Clone(token.OwnerAddress), operation, arguments); err != nil {
		return errors.Join(errDRWAManager, err)
	}
	if err = mutate(token); err != nil {
		return errors.Join(errDRWAManager, err)
	}
	if err = e.saveToken(tokenID, token); err != nil {
		return errors.Join(errDRWAManager, err)
	}
	if len(context.outputAccounts) != outputs || len(context.logs) != logs {
		// The shared internal mutation sends and logs nothing; anything here
		// would be a native fan-out for a regulated token.
		return errDRWAManager
	}
	if err = admin.CarryManagerEffect(bytes.Clone(tokenID), operation, arguments); err != nil {
		return errors.Join(errDRWAManager, err)
	}
	return nil
}

// drwaManagerRegulated is the entry frame the protected manager operations
// share: the native context of the metachain ESDT system contract, a verified
// admin context, and a token this node classifies as regulated.
func (e *esdt) drwaManagerRegulated(admin drwaManagerContext, tokenID []byte, valid bool,
	run func(context *vmContext) error) (err error) {
	e.mutExecution.Lock()
	defer e.mutExecution.Unlock()
	return e.drwaManagerRegulatedLocked(admin, tokenID, valid, run)
}

func (e *esdt) drwaManagerRegulatedLocked(admin drwaManagerContext, tokenID []byte, valid bool,
	run func(context *vmContext) error) (err error) {
	context, native := e.eei.(*vmContext)
	if !native || check.IfNil(admin) || !context.drwaClassifierConfigured || check.IfNil(context.drwaClassifier) ||
		!bytes.Equal(e.esdtSCAddress, core.ESDTSCAddress) || !bytes.Equal(context.scAddress, core.ESDTSCAddress) ||
		!vmcommon.ValidateToken(tokenID) || !valid {
		return errDRWAManager
	}
	entered := false
	_, err = context.drwaClassifier.WithTokenClassification(context.userAccountsDB, tokenID,
		func(regulated bool) (*vmcommon.VMOutput, error) {
			entered = true
			// The protected path administers regulated tokens only: an ordinary
			// token keeps its own manager and the public endpoints.
			if !regulated {
				return nil, errDRWAManager
			}
			return nil, run(context)
		})
	if err != nil && !entered {
		return errors.Join(errDRWAManager, err)
	}
	return err
}

// drwaManagerTransferNFTCreateRoleName and drwaManagerStopNFTCreateName name
// the two creation-privilege mutations to the verified context by the native
// wire names of the operations whose internal logic the protected path runs.
const (
	drwaManagerTransferNFTCreateRoleName = "transferNFTCreateRole"
	drwaManagerStopNFTCreateName         = "stopNFTCreate"
)

// drwaManagerTransferNFTCreateRole is the protected creator replacement of
// Part A E.13 (F03) on the metachain, under the owner's ledger decision of
// 7 October 2026 (alternative B): for a regulated token whose immutable
// creation profile has canTransferNFTCreateRole=true, under a verified DRWA
// admin context only, it runs the internal logic of the native
// transferNFTCreateRole: the create role leaves the one address that holds it
// (deleteNFTCreateRole) and is recorded for the successor. The conditions of
// the native endpoint apply unchanged, with two more that the regulated
// profile fixes: creation is not stopped, and the token is not a multi-shard
// creation token (canCreateMultiShard=false; the supply-origin shard never
// changes).
//
// It does not call the public endpoint and forges no caller; the public
// endpoint stays denied for a regulated token. It does not send the native
// ESDTNFTCreateRoleTransfer message, which every shard refuses for a
// regulated token on its public dispatch; the context carries that exact
// message as a protected admin leg. The arguments the context verifies and
// carries are the native ones: token, current creator, successor. Whether the
// successor is admissible, on the creator's shard and named by the binding in
// force is the context's verification.
func (e *esdt) drwaManagerTransferNFTCreateRole(admin drwaManagerContext, tokenID, current, successor []byte) error {
	valid := e.isAddressValid(current) && e.isAddressValid(successor) && !bytes.Equal(current, successor)
	return e.drwaManagerRegulated(admin, tokenID, valid, func(context *vmContext) error {
		arguments := [][]byte{bytes.Clone(tokenID), bytes.Clone(current), bytes.Clone(successor)}
		return e.drwaManagerMutation(context, admin, tokenID, drwaManagerTransferNFTCreateRoleName,
			func(token *ESDTDataV2) ([][]byte, error) {
				if !token.CanTransferNFTCreateRole || token.CanCreateMultiShard || token.NFTCreateStopped ||
					bytes.Equal(token.TokenType, []byte(core.FungibleESDT)) {
					return nil, errDRWAManager
				}
				return arguments, nil
			},
			func(token *ESDTDataV2) error {
				if _, code := e.deleteNFTCreateRole(token, current); code != vmcommon.Ok {
					return errors.New(context.returnMessage)
				}
				role, isNew := getRolesForAddress(token, successor)
				if getRoleIndex(role, []byte(core.ESDTRoleNFTCreate)) >= 0 {
					return errDRWAManager
				}
				role.Roles = append(role.Roles, []byte(core.ESDTRoleNFTCreate))
				if isNew {
					token.SpecialRoles = append(token.SpecialRoles, role)
				}
				return nil
			})
	})
}

// drwaManagerStopNFTCreate is the protected terminal removal of the creation
// privilege of Part A E.13 (F02) on the metachain: for a regulated token,
// under a verified DRWA admin context only, it runs the internal logic of the
// native stopNFTCreate: the create role leaves every address that holds it
// and the record is marked NFTCreateStopped. It is admitted only where the
// native re-grant guard is active (NFTStopCreateFlag): without the guard a
// later grant would restore the privilege, and the stop would not be
// terminal.
//
// It is no replacement mechanism: after it no address holds the role, the
// protected transfer refuses a stopped token, and the protected grant runs the
// native guard. The native ESDTUnSetRole messages are not sent; the context
// carries one protected admin leg for each former holder. The arguments the
// context verifies and carries are the token followed by the former holders in
// the record's order.
func (e *esdt) drwaManagerStopNFTCreate(admin drwaManagerContext, tokenID []byte) error {
	return e.drwaManagerRegulated(admin, tokenID, true, func(context *vmContext) error {
		holders := func(token *ESDTDataV2) [][]byte {
			var addresses [][]byte
			for _, role := range token.SpecialRoles {
				if getRoleIndex(role, []byte(core.ESDTRoleNFTCreate)) >= 0 {
					addresses = append(addresses, bytes.Clone(role.Address))
				}
			}
			return addresses
		}
		return e.drwaManagerMutation(context, admin, tokenID, drwaManagerStopNFTCreateName,
			func(token *ESDTDataV2) ([][]byte, error) {
				if !e.enableEpochsHandler.IsFlagEnabled(common.NFTStopCreateFlag) || token.NFTCreateStopped ||
					bytes.Equal(token.TokenType, []byte(core.FungibleESDT)) {
					return nil, errDRWAManager
				}
				return append([][]byte{bytes.Clone(tokenID)}, holders(token)...), nil
			},
			func(token *ESDTDataV2) error {
				if _, code := e.deleteNFTCreateRole(token, nil); code != vmcommon.Ok {
					return errors.New(context.returnMessage)
				}
				token.NFTCreateStopped = true
				return nil
			})
	})
}

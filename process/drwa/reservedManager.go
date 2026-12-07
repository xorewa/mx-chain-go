package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// reservedManagerKey holds the reserved manager identity the metachain genesis
// committed (owner decision 53). Genesis is its only writer.
const reservedManagerKey = core.ProtectedKeyPrefix + "DRWA@param@reservedManager"

// ErrReservedManager is returned when the reserved manager identity is not
// free at genesis, or is not the committed one at use.
var ErrReservedManager = errors.New("DRWA reserved manager identity refused")

// ReservedManagerAddress returns a copy of the reserved manager identity.
func ReservedManagerAddress() []byte { return bytes.Clone(vm.DRWAManagerAddress) }

// CheckReservedManagerFree is the genesis collision check: no system contract
// of the node is registered at the reserved manager identity, and the store
// holds no account with code at it. systemContracts are the addresses of the
// node's system-contract registry.
func CheckReservedManagerFree(accounts state.AccountsAdapter, systemContracts [][]byte) error {
	if check.IfNil(accounts) {
		return ErrReservedManager
	}
	reserved := ReservedManagerAddress()
	for _, address := range systemContracts {
		if bytes.Equal(address, reserved) {
			return ErrReservedManager
		}
	}
	account, err := accounts.GetExistingAccount(reserved)
	if err != nil {
		if errors.Is(err, state.ErrAccNotFound) {
			return nil
		}
		return errors.Join(ErrReservedManager, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) || len(user.GetCodeHash()) != 0 || len(user.GetCodeMetadata()) != 0 {
		return ErrReservedManager
	}
	return nil
}

// CommittedReservedManager reads the manager identity genesis committed and
// returns it. It is the one source of the manager for every consumer. A store
// without the parameter, an unreadable one, and a committed value other than
// the reserved identity of this binary are errors: the identity never changes
// after genesis, and a node does not act on a store that says otherwise.
func CommittedReservedManager(accounts state.AccountsAdapter) ([]byte, error) {
	if check.IfNil(accounts) {
		return nil, ErrReservedManager
	}
	account, err := accounts.GetExistingAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return nil, errors.Join(ErrReservedManager, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return nil, ErrReservedManager
	}
	return committedReservedManagerAccount(user)
}

// The native genesis identity decoder also operates on an independently
// selected final system-account view, without reading a changing live store.
func committedReservedManagerAccount(user state.UserAccountHandler) ([]byte, error) {
	committed, _, err := user.RetrieveValue([]byte(reservedManagerKey))
	if err != nil {
		return nil, errors.Join(ErrReservedManager, err)
	}
	if !bytes.Equal(committed, vm.DRWAManagerAddress) {
		return nil, ErrReservedManager
	}
	return bytes.Clone(committed), nil
}

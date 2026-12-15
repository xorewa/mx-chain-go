package systemSmartContracts

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x55SelectedRoleFaultStore struct {
	state.AccountsAdapter
	loadErr, valueErr, saveErr error
}

func (s *x55SelectedRoleFaultStore) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, core.ESDTSCAddress) && s.loadErr != nil {
		return nil, s.loadErr
	}
	account, err := s.AccountsAdapter.LoadAccount(address)
	if err != nil || s.valueErr == nil || !bytes.Equal(address, core.ESDTSCAddress) {
		return account, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return account, nil
	}
	return &x55SelectedRoleFaultAccount{UserAccountHandler: user, valueErr: s.valueErr}, nil
}

func (s *x55SelectedRoleFaultStore) SaveAccount(account vmcommon.AccountHandler) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	if wrapped, ok := account.(*x55SelectedRoleFaultAccount); ok {
		account = wrapped.UserAccountHandler
	}
	return s.AccountsAdapter.SaveAccount(account)
}

type x55SelectedRoleFaultAccount struct {
	state.UserAccountHandler
	valueErr error
}

func (a *x55SelectedRoleFaultAccount) SaveKeyValue([]byte, []byte) error { return a.valueErr }

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// Each injected native-store failure must undo the attempted manager role
// mutation before an admin carrier can be credited.
func TestX55SelectedManagerRoleNativeStoreFaultsRollback(t *testing.T) {
	for _, fault := range []string{"account load", "record save", "account save"} {
		t.Run(fault, func(t *testing.T) {
			e, context, store, _ := qualSP234R03HManager(t, nil)
			x55ReserveNativeManager(t, e, store)
			beforeRoot, beforeJournal := qualSP234R03HPersisted(t, store)
			injected := errors.New("synthetic native store fault")
			broken := &x55SelectedRoleFaultStore{AccountsAdapter: store}
			switch fault {
			case "account load":
				broken.loadErr = injected
			case "record save":
				broken.valueErr = injected
			case "account save":
				broken.saveErr = injected
			}
			context.userAccountsDB = broken
			selected := &qualSP234Admin{manager: vm.DRWAManagerAddress}
			err := e.ApplyDRWASelectedRole(selected, qualSP234Token, qualSP234Holder, []byte(core.ESDTRoleLocalMint))
			require.ErrorIs(t, err, injected)
			afterRoot, afterJournal := qualSP234R03HPersisted(t, store)
			require.Equal(t, beforeRoot, afterRoot)
			require.Equal(t, beforeJournal, afterJournal)
			require.Empty(t, context.storageUpdate)
			require.Empty(t, qualSP234Record(t, e).SpecialRoles)
			require.Zero(t, selected.carried)
		})
	}
}

func TestX55SelectedManagerRoleMissingNativeOverlayRefuses(t *testing.T) {
	e, context, store, _ := qualSP234R03HManager(t, nil)
	x55ReserveNativeManager(t, e, store)
	beforeRoot, beforeJournal := qualSP234R03HPersisted(t, store)
	selected := &qualSP234Admin{manager: vm.DRWAManagerAddress}
	carrier := selectedDRWAManagerContext{owner: selected, context: context}
	require.ErrorIs(t, carrier.CarryManagerEffect(qualSP234Token, drwaManagerSetSpecialRoleName,
		[][]byte{qualSP234Token, qualSP234Holder, []byte(core.ESDTRoleLocalMint)}), errDRWAManager)
	afterRoot, afterJournal := qualSP234R03HPersisted(t, store)
	require.Equal(t, beforeRoot, afterRoot)
	require.Equal(t, beforeJournal, afterJournal)
	require.Zero(t, selected.carried)
}

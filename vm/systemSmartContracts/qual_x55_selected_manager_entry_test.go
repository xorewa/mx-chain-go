package systemSmartContracts

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func x55ReserveNativeManager(t *testing.T, e *esdt, store state.AccountsAdapter) {
	t.Helper()
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	raw, _, err := user.RetrieveValue(qualSP234Token)
	require.NoError(t, err)
	token := &ESDTDataV2{}
	require.NoError(t, e.marshalizer.Unmarshal(token, raw))
	token.OwnerAddress = bytes.Clone(vm.DRWAManagerAddress)
	raw, err = e.marshalizer.Marshal(token)
	require.NoError(t, err)
	require.NoError(t, user.SaveKeyValue(qualSP234Token, raw))
	require.NoError(t, store.SaveAccount(user))
	_, err = store.Commit()
	require.NoError(t, err)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The installed contract entry must use the protected native mutation and
// return its storage result, while a missing verified context stays closed.
func TestX55SelectedManagerRoleEntry(t *testing.T) {
	require.Nil(t, (&esdt{}).DRWAAccountStore(), "an unbound native contract has no account store")
	e, context, store, _ := qualSP234R03HManager(t, nil)
	require.Same(t, store, e.DRWAAccountStore())
	role := []byte(core.ESDTRoleLocalMint)
	require.Error(t, e.ApplyDRWASelectedRole(nil, qualSP234Token, qualSP234Holder, role))
	require.Empty(t, qualSP234Record(t, e).SpecialRoles)
	context.storageUpdate["unrelated"] = map[string][]byte{"item": []byte("untouched")}
	require.Error(t, e.ApplyDRWASelectedRole(&qualSP234Admin{manager: vm.DRWAManagerAddress}, qualSP234Token, qualSP234Holder, role))
	require.Empty(t, qualSP234Record(t, e).SpecialRoles)
	delete(context.storageUpdate, "unrelated")

	selected := &qualSP234Admin{manager: vm.DRWAManagerAddress}
	// The fixture manager is intentionally different from the reserved manager.
	// A selected context cannot borrow that token's manager authority.
	require.Error(t, e.ApplyDRWASelectedRole(selected, qualSP234Token, qualSP234Holder, role))
	require.Empty(t, qualSP234Record(t, e).SpecialRoles)

	x55ReserveNativeManager(t, e, store)
	require.NoError(t, e.ApplyDRWASelectedRole(selected, qualSP234Token, qualSP234Holder, role))
	require.Equal(t, [][]byte{role}, qualSP234Record(t, e).SpecialRoles[0].Roles)
	require.Empty(t, context.storageUpdate, "the native record must be persisted, not left in a VM overlay")
	reader, err := NewDRWABurnRoleReader(store, e.marshalizer)
	require.NoError(t, err)
	actual, err := reader.TokenAdminRecord(qualSP234Token)
	require.NoError(t, err)
	require.Equal(t, [][]byte{role}, actual.Roles[0].Roles)
	require.Equal(t, 1, selected.carried)
}

func TestX55SelectedManagerRoleCarryRollback(t *testing.T) {
	e, context, store, _ := qualSP234R03HManager(t, nil)
	x55ReserveNativeManager(t, e, store)
	root, journal := qualSP234R03HPersisted(t, store)
	selected := &qualSP234Admin{manager: vm.DRWAManagerAddress, carryErr: errors.New("synthetic carrier fault")}
	require.Error(t, e.ApplyDRWASelectedRole(selected, qualSP234Token, qualSP234Holder, []byte(core.ESDTRoleLocalMint)))
	after, afterJournal := qualSP234R03HPersisted(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Empty(t, context.storageUpdate)
	require.Empty(t, qualSP234Record(t, e).SpecialRoles)
}

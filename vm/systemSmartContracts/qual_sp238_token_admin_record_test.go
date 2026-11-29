package systemSmartContracts

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the reader of a token's whole management record, over the record
// the native contract itself creates and writes: every property, the stop
// states and every special-role assignment come back as written.
func TestQualSP238TokenAdminRecordAsTheNativeContractWroteIt(t *testing.T) {
	e, _, s, _, _, _ := qualNativeRegistration(t)
	owner := []byte(strings.Repeat("o", 32))
	id, token, err := e.createNewToken(owner, []byte("RegulatedToken"), []byte("REGUL"), big.NewInt(0), 2,
		[][]byte{[]byte("canFreeze"), []byte("true"), []byte("canAddSpecialRoles"), []byte("true")}, []byte(core.SemiFungibleESDT))
	require.NoError(t, err)
	holder, origin := []byte(strings.Repeat("h", 32)), []byte(strings.Repeat("s", 32))
	token.SpecialRoles = []*ESDTRoles{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}},
		{Address: origin, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTAddQuantity)}}}
	token.IsPaused, token.NFTCreateStopped = true, true
	raw, err := e.marshalizer.Marshal(token)
	require.NoError(t, err)
	account, err := s.GetExistingAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SaveKeyValue(id, raw))
	require.NoError(t, user.SaveKeyValue([]byte("CORRUPT-0a1b2c"), []byte{0xff, 0xff, 0xff}))
	untyped, err := e.marshalizer.Marshal(&ESDTDataV2{OwnerAddress: owner})
	require.NoError(t, err)
	require.NoError(t, user.SaveKeyValue([]byte("UNTYPED-0a1b2c"), untyped))
	require.NoError(t, s.SaveAccount(user))

	reader, err := NewDRWABurnRoleReader(s, e.marshalizer)
	require.NoError(t, err)
	record, err := reader.TokenAdminRecord(id)
	require.NoError(t, err)
	require.Equal(t, vm.DRWATokenAdminRecord{Owner: owner, TokenType: []byte(core.SemiFungibleESDT),
		Mintable: token.Mintable, Burnable: token.Burnable, CanPause: token.CanPause, CanFreeze: true, CanWipe: token.CanWipe,
		Upgradable: token.Upgradable, CanChangeOwner: token.CanChangeOwner, IsPaused: true, CanAddSpecialRoles: true, NFTCreateStopped: true,
		CanTransferNFTCreateRole: token.CanTransferNFTCreateRole, CanCreateMultiShard: token.CanCreateMultiShard,
		Roles: []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}},
			{Address: origin, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTAddQuantity)}}}}, record)
	// Copies: a change of the returned record does not reach the store.
	record.Owner[0], record.Roles[0].Address[0], record.Roles[1].Roles[0][0] = 'x', 'x', 'x'
	again, err := reader.TokenAdminRecord(id)
	require.NoError(t, err)
	require.Equal(t, owner, again.Owner)
	require.Equal(t, holder, again.Roles[0].Address)
	require.Equal(t, []byte(core.ESDTRoleNFTCreate), again.Roles[1].Roles[0])

	for label, absent := range map[string]string{"no record": "ABSENT-0a1b2c", "an undecodable record": "CORRUPT-0a1b2c", "a record without a type": "UNTYPED-0a1b2c"} {
		_, err = reader.TokenAdminRecord([]byte(absent))
		require.ErrorIs(t, err, ErrDRWABurnRoleRead, label)
	}
	fault := errors.New("selected read fault")
	failing, err := NewDRWABurnRoleReader(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return nil, fault
	}}, e.marshalizer)
	require.NoError(t, err)
	_, err = failing.TokenAdminRecord(id)
	require.ErrorIs(t, err, fault)
	other, err := NewDRWABurnRoleReader(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.PeerAccountHandlerMock{}, nil
	}}, e.marshalizer)
	require.NoError(t, err)
	_, err = other.TokenAdminRecord(id)
	require.ErrorIs(t, err, ErrDRWABurnRoleRead)
	items, err := NewDRWABurnRoleReader(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.StateUserAccountHandlerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, fault }}, nil
	}}, e.marshalizer)
	require.NoError(t, err)
	_, err = items.TokenAdminRecord(id)
	require.ErrorIs(t, err, fault)
}

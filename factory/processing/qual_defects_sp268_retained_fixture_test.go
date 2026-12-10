package processing

import (
	"bytes"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// Retained local component fixture from b475eabfba, not authentic programme state.
var qualSP268MetaFamilies = map[string]string{"F": core.FungibleESDT, "S": core.SemiFungibleESDT}

func qualSP268MetaToken(regulated bool, family string) string {
	if regulated {
		return "RWA" + family + "-abcdef"
	}
	return "ORD" + family + "-abcdef"
}

// qualSP268MetaStore holds, per family, one regulated (registered) and one
// ordinary token owned by the callers of these tests, every upgradeable
// property enabled and a second address with the native roles.
func qualSP268MetaStore(t *testing.T) *state.AccountsDB {
	t.Helper()
	var regulated []string
	for family := range qualSP268MetaFamilies {
		regulated = append(regulated, qualSP268MetaToken(true, family))
	}
	sort.Strings(regulated)
	store := qualSP225GenesisStore(t, regulated...)
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	owner, holder := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for family, tokenType := range qualSP268MetaFamilies {
		roles := [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}
		if family != "F" {
			roles = [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn), []byte(core.ESDTRoleNFTAddQuantity)}
		}
		for _, isRegulated := range []bool{true, false} {
			token := qualSP268MetaToken(isRegulated, family)
			record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: owner,
				TokenName: []byte("Token" + family), TickerName: []byte(token[:len(token)-7]), TokenType: []byte(tokenType),
				Mintable: true, Burnable: true, CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true, CanChangeOwner: true,
				CanAddSpecialRoles: true, CanTransferNFTCreateRole: true, CanCreateMultiShard: false,
				SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: holder, Roles: roles}}})
			require.NoError(t, marshalErr)
			require.NoError(t, contract.SaveKeyValue([]byte(token), record))
		}
	}
	require.NoError(t, store.SaveAccount(contract))
	_, err = store.Commit()
	require.NoError(t, err)
	return store
}

func qualSP268MetaRecord(t *testing.T, node *qualSP225Node, token string) []byte {
	t.Helper()
	account, err := node.user.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	stored, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(token))
	require.NoError(t, err)
	return bytes.Clone(stored)
}

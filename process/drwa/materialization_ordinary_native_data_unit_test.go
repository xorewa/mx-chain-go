package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The activation materialization verifier consumes the two native token
// record views. Read those same views for ordinary tokens after cold reopen;
// no regulated registration, readiness record, ACK, or authority is created.
func TestOrdinaryNativeRegistrationMaterializationDataReadback(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	marshaller := &marshal.GogoProtoMarshalizer{}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			store := qualContainmentStore(t)
			token := []byte("SAMPLE-abcdef")
			ordinaryOwner := bytes.Repeat([]byte{1}, 32)
			record := &systemSmartContracts.ESDTDataV2{
				OwnerAddress: ordinaryOwner, TokenName: []byte("Ordinary"), TickerName: []byte("SAMPLE"),
				TokenType: []byte(family), CanPause: true, CanFreeze: true, CanWipe: true,
				Upgradable: true, CanChangeOwner: true, CanAddSpecialRoles: true,
			}
			raw, err := marshaller.Marshal(record)
			require.NoError(t, err)
			account, err := store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
			require.NoError(t, store.SaveAccount(account))
			store = qualSP224Reopen(t, store)
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
			require.NoError(t, err)
			root, journal := qualSP224State(t, store)
			observedFamily, err := reader.TokenFamily(token)
			require.NoError(t, err)
			admin, err := reader.TokenAdminRecord(token)
			require.NoError(t, err)
			require.Equal(t, []byte(family), observedFamily)
			require.Equal(t, vm.DRWATokenAdminRecord{
				Owner: ordinaryOwner, TokenType: observedFamily, CanPause: true, CanFreeze: true,
				CanWipe: true, Upgradable: true, CanChangeOwner: true, CanAddSpecialRoles: true,
			}, admin)
			afterRoot, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// TestOrdinaryNativeMaterializationPropertyReadback covers the native record
// property interpretation on ordinary records only. The owner is an ordinary
// EOA; property shape does not establish manager identity or registration.
func TestOrdinaryNativeMaterializationPropertyReadback(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	marshaller := &marshal.GogoProtoMarshalizer{}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			store := qualContainmentStore(t)
			token := []byte("SAMPLE-abcdef")
			ordinaryOwner := bytes.Repeat([]byte{1}, 32)
			creator := family != core.FungibleESDT
			ordinary := &systemSmartContracts.ESDTDataV2{
				OwnerAddress: ordinaryOwner, TokenName: []byte("Ordinary"), TickerName: []byte("SAMPLE"),
				TokenType: []byte(family), CanAddSpecialRoles: true, CanTransferNFTCreateRole: creator,
			}
			raw, err := marshaller.Marshal(ordinary)
			require.NoError(t, err)
			account, err := store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
			require.NoError(t, store.SaveAccount(account))
			store = qualSP224Reopen(t, store)
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
			require.NoError(t, err)
			root, journal := qualSP224State(t, store)
			admin, err := reader.TokenAdminRecord(token)
			require.NoError(t, err)
			require.Equal(t, vm.DRWATokenAdminRecord{
				Owner: ordinaryOwner, TokenType: []byte(family), CanAddSpecialRoles: true,
				CanTransferNFTCreateRole: creator,
			}, admin)
			require.True(t, setupManagerPropertiesMatch(admin, family))
			creatorFlag := byte(0)
			if creator {
				creatorFlag = 1
			}
			require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, creatorFlag, 0}, tokenAdminFlags(admin))
			afterRoot, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, journal, afterJournal)
		})
	}
}

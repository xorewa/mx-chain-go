package drwa

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Test-scoped ordinary definitions exercise the existing native bootstrap
// reader, not a reserved manager, regulated registration or admission path.
// A real populated account root is also not an original-empty observation.
func TestQualSP270OrdinaryNativeBootstrapFamilyReadback(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		t.Run(fmt.Sprintf("balanced_%t", balanced), func(t *testing.T) {
			sp270OrdinaryNativeBootstrapFamilyReadback(t, balanced)
		})
	}
}

func sp270OrdinaryNativeBootstrapFamilyReadback(t *testing.T, balanced bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ordinary")
	store, closeStore := qualConvergenceDiskOpen(t, path, balanced)
	// This component fixture has an actual empty account root, but not
	// the sealed same-runner original-store receipt from the operator.
	// A local root is not sufficient for a complete deployment inventory.
	emptyRoot, emptyJournal := qualSP224State(t, store)
	require.Equal(t, common.EmptyTrieHash, emptyRoot)
	require.Zero(t, emptyJournal)
	local, intents, creation := D16OriginalAccountInventory(core.MetachainShardId, emptyRoot, false)
	require.NotEmpty(t, local)
	require.Nil(t, intents)
	require.Nil(t, creation)
	marshaller := &marshal.GogoProtoMarshalizer{}
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2,
		core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	for i, family := range families {
		token := []byte(fmt.Sprintf("ORD-%06x", i+1))
		owner := bytes.Repeat([]byte{byte(i + 1)}, 32)
		ordinary := &systemSmartContracts.ESDTDataV2{
			OwnerAddress: owner, TokenName: []byte("Ordinary"), TickerName: []byte("ORD"),
			TokenType: []byte(family), CanChangeOwner: true, CanAddSpecialRoles: true,
		}
		raw, marshalErr := marshaller.Marshal(ordinary)
		require.NoError(t, marshalErr)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
	}
	require.NoError(t, store.SaveAccount(account))
	committed, err := store.Commit()
	require.NoError(t, err)
	closeStore()
	store, _ = qualConvergenceDiskOpen(t, path, balanced)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
	root, journal := qualSP224State(t, store)
	require.Equal(t, committed, root)
	require.Len(t, root, len(common.EmptyTrieHash))
	require.NotEqual(t, common.EmptyTrieHash, root)
	require.Zero(t, journal)

	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
	require.NoError(t, err)
	for i, family := range families {
		t.Run(family, func(t *testing.T) {
			token := []byte(fmt.Sprintf("ORD-%06x", i+1))
			owner := bytes.Repeat([]byte{byte(i + 1)}, 32)
			record, readErr := readNativeTokenAdminData(reader, token)
			require.NoError(t, readErr)
			require.Equal(t, token, record.token)
			require.Equal(t, vm.DRWATokenAdminRecord{
				Owner: owner, TokenType: []byte(family), CanChangeOwner: true,
				CanAddSpecialRoles: true,
			}, record.record)

			// Native readback is detached and read-only.
			record.record.Owner[0] = 0xff
			record.record.TokenType[0] = 0xff
			again, againErr := readNativeTokenAdminData(reader, token)
			require.NoError(t, againErr)
			require.Equal(t, owner, again.record.Owner)
			require.Equal(t, []byte(family), again.record.TokenType)
		})
	}

	// The original-store flag is false for this populated fixture. The
	// empty-root producer cannot turn ordinary population into a class
	// inventory, even though the native token reader sees the definitions.
	scopes, intents, creation := D16OriginalAccountInventory(core.MetachainShardId, root, false)
	require.Empty(t, scopes)
	require.Nil(t, intents)
	require.Nil(t, creation)
	afterRoot, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}

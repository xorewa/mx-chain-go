package systemSmartContracts

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// The complete ordinary family inventory remains distinct after one common
// commit and reopen. These are ordinary creator records, not registrations.
func TestQualFresh19SP238OrdinaryFamilyInventoryAfterReopen(t *testing.T) {
	e, _, store, _, _, _ := qualNativeRegistration(t)
	flags := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.RemoveActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT,
		core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	type specimen struct {
		id, owner, raw []byte
		family         string
	}
	var inventory []specimen
	for i, family := range families {
		owner := bytes.Repeat([]byte{byte(i + 1)}, 32)
		id, created, err := e.createNewToken(owner, []byte("OrdinaryFamily"), []byte(fmt.Sprintf("FAM%d", i)),
			new(big.Int), 0, nil, []byte(family))
		require.NoError(t, err)
		require.True(t, drwaBootstrapNativeRecordInert(created, owner, []byte(family)))
		raw, err := e.marshalizer.Marshal(created)
		require.NoError(t, err)
		for _, previous := range inventory {
			require.NotEqual(t, previous.id, id)
		}
		acc, err := store.GetExistingAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		user := acc.(state.UserAccountHandler)
		require.NoError(t, user.SaveKeyValue(id, raw))
		require.NoError(t, store.SaveAccount(user))
		inventory = append(inventory, specimen{bytes.Clone(id), owner, raw, family})
	}
	root, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	reader, err := NewDRWABurnRoleReader(store, e.marshalizer)
	require.NoError(t, err)

	for i := len(inventory) - 1; i >= 0; i-- {
		spec := inventory[i]
		t.Run(spec.family, func(t *testing.T) {
			raw := qualNativeRegistrationValue(t, store, core.ESDTSCAddress, spec.id)
			require.Equal(t, spec.raw, raw)
			var record ESDTDataV2
			require.NoError(t, e.marshalizer.Unmarshal(&record, raw))
			require.True(t, drwaBootstrapNativeRecordInert(&record, spec.owner, []byte(spec.family)))
			family, err := reader.TokenFamily(spec.id)
			require.NoError(t, err)
			require.Equal(t, []byte(spec.family), family)
			admin, err := reader.TokenAdminRecord(spec.id)
			require.NoError(t, err)
			require.Equal(t, spec.owner, admin.Owner)
			require.Equal(t, []byte(spec.family), admin.TokenType)
			require.Empty(t, admin.Roles)
		})
	}
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}

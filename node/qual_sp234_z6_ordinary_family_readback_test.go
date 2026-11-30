package node_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data/api"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Ordinary registry display only: these detached native metadata records are
// not an issuance, role grant, or assertion of current on-chain authority.
func TestQualSP234Z6OrdinaryFamilyReadback(t *testing.T) {
	address := testscommon.TestPubKeyAlice
	account := createAcc(address)
	families := []struct {
		id, nativeType string
		roles          []string
	}{
		{"FUNG-000001", core.FungibleESDT, []string{core.ESDTRoleLocalMint}},
		{"NFTV-000002", core.NonFungibleESDTv2, []string{core.ESDTRoleNFTCreate}},
		{"DNFT-000003", core.DynamicNFTESDT, []string{core.ESDTRoleNFTCreate}},
		{"SEMI-000004", core.SemiFungibleESDT, []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity}},
		{"META-000005", core.MetaESDT, []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity}},
		{"DSFT-000006", core.DynamicSFTESDT, []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity}},
		{"DMET-000007", core.DynamicMetaESDT, []string{core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity}},
	}
	leaves := make([]core.KeyValueHolder, 0, len(families))
	for _, family := range families {
		roles := make([][]byte, 0, len(family.roles))
		for _, role := range family.roles {
			roles = append(roles, []byte(role))
		}
		data, err := getMarshalizer().Marshal(&systemSmartContracts.ESDTDataV2{
			TokenName:    []byte(family.id[:4]),
			TokenType:    []byte(family.nativeType),
			OwnerAddress: bytes.Clone(address),
			SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: bytes.Clone(address), Roles: roles}},
		})
		require.NoError(t, err)
		leaves = append(leaves, keyValStorage.NewKeyValStorage([]byte(family.id), data))
	}
	account.SetDataTrie(&trieMock.TrieStub{
		GetAllLeavesOnChannelCalled: func(channels *common.TrieIteratorChannels, _ context.Context, _ []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
			go func() {
				for _, leaf := range leaves {
					channels.LeavesChan <- leaf
				}
				close(channels.LeavesChan)
				channels.ErrChan.Close()
			}()
			return nil
		},
		RootCalled: func() ([]byte, error) { return nil, nil },
	})
	accDB := &stateMock.AccountsStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ common.RootHashHolder) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, nil, nil
		},
	}
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		FinalStateAccountsWrapper:      accDB,
		CurrentStateAccountsWrapper:    accDB,
		HistoricalStateAccountsWrapper: accDB,
	})
	require.NoError(t, err)
	stateComponents := getDefaultStateComponents()
	stateComponents.AccountsRepo = repo
	processComponents := getDefaultProcessComponents()
	processComponents.ShardCoord = &mock.ShardCoordinatorMock{SelfShardId: core.MetachainShardId}
	n, err := node.NewNode(
		node.WithCoreComponents(getDefaultCoreComponents()),
		node.WithDataComponents(getDefaultDataComponents()),
		node.WithStateComponents(stateComponents),
		node.WithProcessComponents(processComponents),
	)
	require.NoError(t, err)

	t.Run("rolesByToken", func(t *testing.T) {
		got, _, err := n.GetESDTsRoles(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
		require.NoError(t, err)
		require.Equal(t, map[string][]string{
			"FUNG-000001": {core.ESDTRoleLocalMint},
			"NFTV-000002": {core.ESDTRoleNFTCreate},
			"DNFT-000003": {core.ESDTRoleNFTCreate},
			"SEMI-000004": {core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity},
			"META-000005": {core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity},
			"DSFT-000006": {core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity},
			"DMET-000007": {core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity},
		}, got)
	})
	t.Run("collectionIdentifiers", func(t *testing.T) {
		got, _, err := n.GetNFTTokenIDsRegisteredByAddress(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"NFTV-000002", "DNFT-000003", "SEMI-000004", "META-000005", "DSFT-000006", "DMET-000007"}, got)
	})
	for _, query := range []struct {
		role string
		ids  []string
	}{
		{core.ESDTRoleLocalMint, []string{"FUNG-000001"}},
		{core.ESDTRoleNFTCreate, []string{"NFTV-000002", "DNFT-000003", "SEMI-000004", "META-000005", "DSFT-000006", "DMET-000007"}},
		{core.ESDTRoleNFTAddQuantity, []string{"SEMI-000004", "META-000005", "DSFT-000006", "DMET-000007"}},
	} {
		t.Run(query.role, func(t *testing.T) {
			got, _, err := n.GetESDTsWithRole(testscommon.TestAddressAlice, query.role, api.AccountQueryOptions{}, context.Background())
			require.NoError(t, err)
			require.ElementsMatch(t, query.ids, got)
		})
	}
}
